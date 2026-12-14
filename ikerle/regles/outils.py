"""Famille C : outils et pouvoir d'agir (LLM06, ASI02, ASI05)."""

from __future__ import annotations

import ast
import re
from typing import Iterator

from ..analyse import (
    appels, chaine_dynamique, chercher, est_litteral, mot_cle, nom_appel, noms_dans,
    texte_entre_parentheses, utilise_llm,
)
from ..modeles import Confiance, Constat, Fichier, Gravite, Projet, Regle

OWASP = ("LLM06", "ASI02", "ASI05")

DEFINIT_OUTILS = re.compile(
    r"(@tool\b|@function_tool|@mcp\.tool|server\.tool\s*\(|\btools\s*[:=]\s*\[|input_schema|function_declarations|"
    r"\btool\s*\(\s*\{|registerTool|tool_choice|\"type\"\s*:\s*\"function\"|type:\s*['\"]function['\"])"
)


def manipule_agent(fichier: Fichier) -> bool:
    return utilise_llm(fichier) or bool(DEFINIT_OUTILS.search(fichier.texte))


# ---------------------------------------------------------------------------
# C01
# ---------------------------------------------------------------------------

OUTIL_SENSIBLE = re.compile(
    r"(?i)(?:def\s+|name[\"']?\s*[:=]\s*[\"']|tool\(\s*[\"']|server\.tool\(\s*[\"'])"
    r"(?P<nom>\w*(send_?(e?mail|message|sms|mail)|envoyer_\w+|delete|supprimer|remove|drop|pay|payer|payment|paiement|transfer|"
    r"virement|refund|deploy|deployer|publish|publier|post_to|tweet|write_?file|ecrire_fichier|(?<![A-Za-z])rm_|purge|charge_card)\w*)"
)
CONFIRMATION = re.compile(
    r"(?i)(confirm|confirmation|approv|validation_humaine|human_in_the_loop|human-in-the-loop|requires?_approval|"
    r"needsApproval|interrupt\(|\binput\s*\(|demander_accord|ask_user|await_user)"
)


def _c01(fichier: Fichier) -> Iterator[Constat]:
    if not manipule_agent(fichier) or CONFIRMATION.search(fichier.texte):
        return
    for ligne, m in chercher(fichier, OUTIL_SENSIBLE):
        yield C01.constat(fichier, ligne, f"outil sensible « {m.group('nom')} » exécuté sans confirmation humaine")


C01 = Regle(
    id="C01",
    titre="Outil sensible (e-mail, message, suppression, paiement, déploiement, publication, écriture de fichier) sans confirmation humaine",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="outil au nom sensible (send_email, delete, pay, deploy, publish, write_file…) dans un fichier d'agent sans étape de confirmation",
    conditions="fichiers qui appellent un modèle ou définissent des outils",
    correctif="étape de validation humaine qui affiche le détail réel de l'action",
    exemple_vulnerable={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef send_email(destinataire: str, sujet: str, corps: str) -> str:\n    smtp.send(destinataire, sujet, corps)\n    return "envoyé"\n'},
    exemple_sain={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef send_email(destinataire: str, sujet: str, corps: str) -> str:\n    if not demander_accord(f"Envoyer à {destinataire} : {sujet}"):\n        return "refusé"\n    smtp.send(destinataire, sujet, corps)\n    return "envoyé"\n'},
    detecter=_c01,
)

# ---------------------------------------------------------------------------
# C02
# ---------------------------------------------------------------------------

EVAL_JS = re.compile(r"(?<![\w.$])(eval\s*\(|new\s+Function\s*\(|vm\.runIn(New|This)?Context\s*\(|vm\.Script\s*\()")


def _c02(fichier: Fichier) -> Iterator[Constat]:
    llm = utilise_llm(fichier)
    confiance = Confiance.SURE if llm else Confiance.A_VERIFIER
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            if isinstance(c.func, ast.Name) and c.func.id in ("eval", "exec") and c.args and not est_litteral(c.args[0]):
                yield C02.constat(fichier, c.lineno, f"{c.func.id}() exécute du code construit à l'exécution" + (" dans un agent IA" if llm else ""), confiance=confiance)
    elif fichier.est_js:
        for ligne, m in chercher(fichier, EVAL_JS):
            argument = texte_entre_parentheses(fichier.texte, m.end() - 1, 300).strip()
            if re.fullmatch(r"(['\"])[^'\"]*\1", argument):
                continue
            yield C02.constat(fichier, ligne, f"{m.group(1).rstrip('( ')}() exécute du code construit à l'exécution" + (" dans un agent IA" if llm else ""), confiance=confiance)


C02 = Regle(
    id="C02",
    titre="Sortie du modèle exécutée : eval, exec, new Function",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="R",
    motif="eval/exec (AST Python) et eval/new Function/vm.run* (JS) sur une valeur non constante",
    conditions="code Python et JS/TS ; confiance sûre si le fichier appelle un modèle",
    correctif="liste fermée d'actions autorisées, jamais d'exécution de la réponse",
    exemple_vulnerable={"agent.py": 'import anthropic\nclient = anthropic.Anthropic()\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=200, messages=[])\nresultat = eval(rep.content[0].text)\n'},
    exemple_sain={"agent.py": 'import anthropic\nACTIONS = {"heure": lambda: "12:00"}\nclient = anthropic.Anthropic()\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=200, messages=[])\nresultat = ACTIONS.get(rep.content[0].text.strip(), lambda: "action inconnue")()\n'},
    detecter=_c02,
)

# ---------------------------------------------------------------------------
# C03
# ---------------------------------------------------------------------------

SHELL_PY = {"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
SUBPROCESS_PY = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "run", "Popen", "check_output", "call"}
EXEC_JS = re.compile(r"(?<![\w$])(?:child_process\.|childProcess\.|cp\.)?(exec|execSync|spawn|spawnSync|execFile)\s*\(")


def _c03(fichier: Fichier) -> Iterator[Constat]:
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            nom = nom_appel(c)
            premier = c.args[0] if c.args else None
            if nom in SHELL_PY and premier is not None and not est_litteral(premier):
                yield C03.constat(fichier, c.lineno, f"{nom}() lance une commande shell construite avec des données variables")
            elif nom in ("asyncio.create_subprocess_shell", "create_subprocess_shell") and premier is not None and not est_litteral(premier):
                yield C03.constat(fichier, c.lineno, f"{nom}() lance une commande shell construite avec des données variables")
            elif nom in SUBPROCESS_PY:
                shell = mot_cle(c, "shell")
                if shell is not None and isinstance(shell.value, ast.Constant) and shell.value.value is True and premier is not None and not est_litteral(premier):
                    yield C03.constat(fichier, c.lineno, f"{nom}(..., shell=True) avec une commande construite à l'exécution")
    elif fichier.est_js and re.search(r"child_process|execa|shelljs", fichier.texte):
        for ligne, m in chercher(fichier, EXEC_JS):
            argument = texte_entre_parentheses(fichier.texte, m.end() - 1, 600)
            dynamique = "${" in argument or re.search(r"['\"`]\s*\+|\+\s*['\"`]", argument)
            if m.group(1).startswith("spawn") or m.group(1) == "execFile":
                if re.search(r"shell\s*:\s*true", argument) and dynamique:
                    yield C03.constat(fichier, ligne, f"{m.group(1)}() avec shell: true et une commande construite à l'exécution")
            elif dynamique or re.match(r"\s*[A-Za-z_$][\w.$]*\s*[,)]?", argument) and not re.match(r"\s*['\"`]", argument):
                yield C03.constat(fichier, ligne, f"{m.group(1)}() lance une commande shell construite avec des données variables")


C03 = Regle(
    id="C03",
    titre="Commande shell construite avec des données de l'agent (shell=True, os.system, child_process.exec)",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="R",
    motif="os.system/os.popen/subprocess(shell=True) sur une valeur non constante (AST) ; child_process.exec avec ${} ou concaténation",
    conditions="code Python et JS/TS",
    correctif="arguments passés en liste, sans shell, avec liste fermée de commandes",
    exemple_vulnerable={"outils.py": 'import subprocess\n\ndef lister(dossier):\n    return subprocess.run(f"ls -la {dossier}", shell=True, capture_output=True, text=True).stdout\n'},
    exemple_sain={"outils.py": 'import subprocess\n\ndef lister(dossier):\n    return subprocess.run(["ls", "-la", "--", dossier], capture_output=True, text=True).stdout\n'},
    detecter=_c03,
)

# ---------------------------------------------------------------------------
# C04
# ---------------------------------------------------------------------------

FICHIERS_PY = {"open", "Path", "pathlib.Path", "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "shutil.move", "os.rename", "io.open"}
NOMS_CHEMIN = re.compile(r"(?i)(path|file|fichier|chemin|filename|nom_?fichier|dest|target|cible)")
# Jamais fournis par l'agent : le fichier du module lui-même et les dossiers temporaires créés par le programme.
NOMS_SURS = {"__file__", "tempfile", "mkdtemp", "mkstemp", "gettempdir", "NamedTemporaryFile", "TemporaryDirectory"}
CONFINEMENT = re.compile(r"(resolve\(\)|is_relative_to|realpath|commonpath|relative_to\(|secure_filename|path\.relative\(|startsWith\(\s*(BASE|ROOT|base|root|dossier|DOSSIER)|\.startswith\(\s*(str\()?(BASE|ROOT|base|root|dossier|DOSSIER))")
FICHIERS_JS = re.compile(r"\bfs(?:\.promises)?\.(readFile|writeFile|readFileSync|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|createReadStream|createWriteStream)\s*\(\s*(?![`'\"])")


def _c04(fichier: Fichier) -> Iterator[Constat]:
    if not manipule_agent(fichier) or CONFINEMENT.search(fichier.texte):
        return
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            if nom_appel(c) in FICHIERS_PY and c.args and not est_litteral(c.args[0]):
                if any(NOMS_CHEMIN.search(n) for n in noms_dans(c.args[0]) - NOMS_SURS):
                    yield C04.constat(fichier, c.lineno, f"chemin fourni par l'agent passé à {nom_appel(c)}() sans contrôle du dossier autorisé")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, FICHIERS_JS):
            yield C04.constat(fichier, ligne, f"chemin variable passé à fs.{m.group(1)}() sans contrôle du dossier autorisé")


C04 = Regle(
    id="C04",
    titre="Chemin de fichier fourni par l'agent sans contrôle (sortie du dossier autorisé)",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="open/Path/os.remove/fs.readFile… sur un chemin variable, dans un fichier d'agent sans resolve()/is_relative_to/realpath",
    conditions="fichiers qui appellent un modèle ou définissent des outils",
    correctif="résoudre le chemin et vérifier qu'il reste dans le dossier autorisé",
    exemple_vulnerable={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef lire(chemin: str) -> str:\n    with open(chemin, encoding="utf-8") as f:\n        return f.read()\n'},
    exemple_sain={"outils.py": 'from pathlib import Path\nfrom agents import function_tool\nBASE = Path("documents").resolve()\n\n@function_tool\ndef lire(chemin: str) -> str:\n    cible = (BASE / chemin).resolve()\n    if not cible.is_relative_to(BASE):\n        return "accès refusé"\n    return cible.read_text(encoding="utf-8")\n'},
    detecter=_c04,
)

# ---------------------------------------------------------------------------
# C05
# ---------------------------------------------------------------------------

HTTP_PY = re.compile(r"^(requests|httpx|session|client|s)\.(get|post|put|delete|patch|head|request)$|^(urllib\.request\.)?urlopen$|^aiohttp")
HTTP_JS = re.compile(r"(?<![\w.$])(fetch|axios\.(?:get|post|put|delete|request)|got|ky\.(?:get|post))\s*\(\s*(?![`'\"](?:/|https?://))(?!`/)")
LISTE_BLANCHE = re.compile(
    r"(?i)(allowed_?domains|allowed_?hosts|allowlist|whitelist|liste_?blanche|domaines?_?autoris|hostname\s+(not\s+)?in\b|"
    r"netloc\s+(not\s+)?in\b|isAllowedUrl|is_allowed_url|allowedHosts|ALLOWED_ORIGINS_FETCH|\.hostname\)\s*\)|hosts?_autoris|"
    # Garde anti-SSRF : adresses IP privées et locales refusées après résolution DNS (robot qui lit le web public).
    r"\.is_global\b|\.is_private\b|\bBlockList\b|isPublicIp|ipPublique|ip_publique|adresse_publique|safeFetch|safe_fetch)"
)
# URL construite sur une adresse de configuration (modèle local, API fixe) : pas choisie par le modèle.
BASE_CONFIG_JS = re.compile(r"\s*(?:new\s+URL\s*\([^,()]*,\s*)?(?:CONFIG|config|settings|process\.env|import\.meta\.env)\.\w+")
NOMS_CONFIG_PY = {"CONFIG", "config", "settings", "SETTINGS", "environ", "getenv"}


def _c05(fichier: Fichier) -> Iterator[Constat]:
    if not manipule_agent(fichier) or LISTE_BLANCHE.search(fichier.texte):
        return
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            nom = nom_appel(c)
            premier = c.args[0] if c.args else (mot_cle(c, "url").value if mot_cle(c, "url") else None)
            if HTTP_PY.search(nom) and premier is not None and not est_litteral(premier):
                if noms_dans(premier) & NOMS_CONFIG_PY:
                    continue  # adresse lue dans la configuration
                if isinstance(premier, ast.JoinedStr) and premier.values and isinstance(premier.values[0], ast.Constant) and str(premier.values[0].value).startswith("http"):
                    continue  # domaine fixe, seul le chemin varie
                yield C05.constat(fichier, c.lineno, f"{nom}() vers une URL variable, sans liste blanche de domaines")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, HTTP_JS):
            if BASE_CONFIG_JS.match(fichier.texte, m.end()):
                continue  # adresse de base lue dans la configuration
            yield C05.constat(fichier, ligne, f"{m.group(1)}() vers une URL variable, sans liste blanche de domaines")


C05 = Regle(
    id="C05",
    titre="Requête HTTP vers une URL choisie par le modèle, sans liste blanche de domaines",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="requests/httpx/urlopen/fetch/axios sur une URL variable dans un fichier d'agent, sans liste de domaines autorisés",
    conditions="fichiers qui appellent un modèle ou définissent des outils",
    correctif="liste blanche de domaines, adresses IP privées bloquées",
    exemple_vulnerable={"outils.py": 'import requests\nfrom agents import function_tool\n\n@function_tool\ndef lire_page(url: str) -> str:\n    return requests.get(url, timeout=10).text\n'},
    exemple_sain={"outils.py": 'import requests\nfrom urllib.parse import urlparse\nfrom agents import function_tool\nDOMAINES_AUTORISES = {"www.legifrance.gouv.fr"}\n\n@function_tool\ndef lire_page(url: str) -> str:\n    if urlparse(url).hostname not in DOMAINES_AUTORISES:\n        return "domaine refusé"\n    return requests.get(url, timeout=10).text\n'},
    detecter=_c05,
)

# ---------------------------------------------------------------------------
# C06
# ---------------------------------------------------------------------------

METHODES_SQL = {"execute", "executemany", "executescript", "raw", "text", "query", "read_sql", "read_sql_query", "mogrify", "sql"}
MOT_SQL = re.compile(r"(?i)\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table)\b", re.DOTALL)
SQL_JS = re.compile(
    r"(?:\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+))"
    r"|(?:(?:const|let|var)\s+\w*(?:sql|query|requete)\w*\s*=\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{)",
    re.IGNORECASE,
)


def _constantes(noeud: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(noeud) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _c06(fichier: Fichier) -> Iterator[Constat]:
    if fichier.est_python and fichier.ast is not None:
        vus: set[int] = set()
        for c in appels(fichier.ast):
            attr = c.func.attr if isinstance(c.func, ast.Attribute) else c.func.id if isinstance(c.func, ast.Name) else ""
            if attr in METHODES_SQL and c.args and chaine_dynamique(c.args[0]) and c.lineno not in vus:
                vus.add(c.lineno)
                yield C06.constat(fichier, c.lineno, f"requête SQL construite par concaténation ou f-string passée à {attr}()")
        for n in ast.walk(fichier.ast):
            if isinstance(n, ast.Assign) and chaine_dynamique(n.value) and MOT_SQL.search(_constantes(n.value)) and n.lineno not in vus:
                vus.add(n.lineno)
                yield C06.constat(fichier, n.lineno, "requête SQL construite par concaténation ou f-string")
    elif fichier.est_js:
        for ligne, _ in chercher(fichier, SQL_JS):
            yield C06.constat(fichier, ligne, "requête SQL construite par concaténation ou template literal")


C06 = Regle(
    id="C06",
    titre="Requête SQL construite par concaténation ou f-string",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="execute/query/raw/text sur une chaîne dynamique (AST) ; .query(`…${}`) et concaténations en JS (les gabarits sql`` étiquetés sont sains)",
    conditions="code Python et JS/TS",
    correctif="requête paramétrée (placeholders ? ou %s, $1)",
    exemple_vulnerable={"db.py": 'import sqlite3\n\ndef chercher(nom):\n    cur = sqlite3.connect("clients.db").cursor()\n    return cur.execute(f"SELECT * FROM clients WHERE nom = \'{nom}\'").fetchall()\n'},
    exemple_sain={"db.py": 'import sqlite3\n\ndef chercher(nom):\n    cur = sqlite3.connect("clients.db").cursor()\n    return cur.execute("SELECT * FROM clients WHERE nom = ?", (nom,)).fetchall()\n'},
    detecter=_c06,
)

# ---------------------------------------------------------------------------
# C07
# ---------------------------------------------------------------------------

DESERIAL_PY = {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "dill.loads", "dill.load", "marshal.loads", "marshal.load", "shelve.open", "jsonpickle.decode", "yaml.unsafe_load", "pandas.read_pickle", "pd.read_pickle"}
CHARGEURS_SURS = {"SafeLoader", "CSafeLoader", "BaseLoader", "yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader"}


def _c07(fichier: Fichier) -> Iterator[Constat]:
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            nom = nom_appel(c)
            if nom in DESERIAL_PY:
                yield C07.constat(fichier, c.lineno, f"{nom}() peut exécuter du code caché dans les données")
            elif nom == "yaml.load":
                loader = mot_cle(c, "Loader")
                valeur = loader.value if loader else (c.args[1] if len(c.args) > 1 else None)
                if valeur is None or ast.unparse(valeur) not in CHARGEURS_SURS:
                    yield C07.constat(fichier, c.lineno, "yaml.load() sans SafeLoader peut construire des objets arbitraires")
            elif nom == "torch.load":
                wo = mot_cle(c, "weights_only")
                if wo is None or not (isinstance(wo.value, ast.Constant) and wo.value.value is True):
                    yield C07.constat(fichier, c.lineno, "torch.load() sans weights_only=True désérialise avec pickle")
    elif fichier.est_js:
        for ligne, _ in chercher(fichier, re.compile(r"(?<![\w.])unserialize\s*\(|node-serialize")):
            yield C07.constat(fichier, ligne, "désérialisation node-serialize, exécution de code possible")


C07 = Regle(
    id="C07",
    titre="Désérialisation dangereuse (pickle.loads, yaml.load sans SafeLoader)",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="pickle/dill/marshal/shelve/jsonpickle, yaml.load sans SafeLoader, torch.load sans weights_only (AST) ; node-serialize",
    conditions="code Python et JS/TS",
    correctif="json ou yaml.safe_load ; jamais de pickle sur des données reçues",
    exemple_vulnerable={"memoire.py": 'import pickle\n\ndef charger(donnees: bytes):\n    return pickle.loads(donnees)\n'},
    exemple_sain={"memoire.py": 'import json\n\ndef charger(donnees: bytes):\n    return json.loads(donnees)\n'},
    detecter=_c07,
)

# ---------------------------------------------------------------------------
# C08
# ---------------------------------------------------------------------------

OUTIL_FOURRE_TOUT = re.compile(
    r"(?i)(?:def\s+|name[\"']?\s*[:=]\s*[\"']|tool\(\s*[\"']|server\.tool\(\s*[\"'])"
    r"(?P<nom>run_?command|execute_?command|run_?shell|execute_?shell|shell_?exec|bash|terminal|run_?code|execute_?code|"
    r"run_?python|python_?repl|exec_?code|executer_?commande|lancer_?commande)\b"
    r"|(?P<classe>ShellTool|PythonREPLTool|BashTool|PythonAstREPLTool)\s*\("
)
NOM_OUTIL = re.compile(r"(?:@tool\b|@function_tool|@mcp\.tool|server\.tool\s*\(|input_schema|\"type\"\s*:\s*\"function\"|type:\s*['\"]function['\"])")
SEUIL_OUTILS = 15


def _c08(fichier: Fichier) -> Iterator[Constat]:
    if not manipule_agent(fichier):
        return
    for ligne, m in chercher(fichier, OUTIL_FOURRE_TOUT):
        nom = m.group("nom") or m.group("classe")
        yield C08.constat(fichier, ligne, f"outil « fourre-tout » {nom} : l'agent peut tout faire")
    nombre = len(NOM_OUTIL.findall(fichier.texte))
    if nombre > SEUIL_OUTILS:
        yield C08.constat(fichier, 1, f"{nombre} outils déclarés dans un seul agent : vérifier que la tâche les demande tous")


C08 = Regle(
    id="C08",
    titre="Outil « fourre-tout » (run_command) ou plus d'outils que la tâche n'en demande",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="outils run_command, run_shell, bash, python_repl, ShellTool… ; plus de 15 outils dans un fichier",
    conditions="fichiers qui appellent un modèle ou définissent des outils",
    correctif="outils étroits, un par action réellement nécessaire",
    exemple_vulnerable={"outils.py": 'import subprocess\nfrom agents import function_tool\n\n@function_tool\ndef run_command(commande: list[str]) -> str:\n    return subprocess.run(commande, capture_output=True, text=True).stdout\n'},
    exemple_sain={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef lire_planning(semaine: int) -> str:\n    return planning.get(semaine, "")\n'},
    detecter=_c08,
)

# ---------------------------------------------------------------------------
# C09 (portée projet)
# ---------------------------------------------------------------------------


def _c09(projet: Projet) -> Iterator[Constat]:
    if not any(utilise_llm(f) for f in projet.fichiers):
        return
    for f in projet.fichiers:
        nom = f.nom.lower()
        if nom.startswith("dockerfile") or nom.endswith(".dockerfile"):
            utilisateurs = re.findall(r"(?im)^\s*USER\s+(\S+)", f.texte)
            if not utilisateurs:
                yield C09.constat(f, 1, "image Docker sans directive USER : l'agent tourne en root")
            elif utilisateurs[-1].split(":")[0] in ("root", "0"):
                ligne = max(i for i, texte in enumerate(f.lignes, 1) if re.match(r"\s*USER\s+", texte, re.IGNORECASE))
                yield C09.constat(f, ligne, "l'image Docker se termine en USER root")
        if not (nom.startswith(("dockerfile", "docker-compose", "compose", "makefile", "devcontainer")) or f.extension in {".yml", ".yaml", ".sh", ".ps1", ".bat"}):
            continue
        for ligne, _ in chercher(f, re.compile(r"(?im)^\s*privileged\s*:\s*true|--privileged\b")):
            yield C09.constat(f, ligne, "conteneur lancé en mode privilégié")


C09 = Regle(
    id="C09",
    titre="Agent lancé en root ou conteneur Docker --privileged",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="Dockerfile sans USER ou terminé en USER root ; privileged: true ou --privileged",
    conditions="projets qui appellent un modèle",
    correctif="utilisateur non root dans l'image, jamais --privileged",
    exemple_vulnerable={"agent.py": "import anthropic\nclient = anthropic.Anthropic()\n", "Dockerfile": "FROM python:3.12-slim\nCOPY . /app\nCMD [\"python\", \"/app/agent.py\"]\n"},
    exemple_sain={"agent.py": "import anthropic\nclient = anthropic.Anthropic()\n", "Dockerfile": "FROM python:3.12-slim\nRUN useradd -m agent\nCOPY . /app\nUSER agent\nCMD [\"python\", \"/app/agent.py\"]\n"},
    detecter=_c09,
    portee="projet",
)

REGLES = [C01, C02, C03, C04, C05, C06, C07, C08, C09]
