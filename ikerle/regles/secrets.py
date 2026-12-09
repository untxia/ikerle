"""Famille A : secrets et identités des agents (LLM02, ASI03)."""

from __future__ import annotations

import base64
import fnmatch
import json
import re
import subprocess
from pathlib import Path
from typing import Iterator

from ..analyse import chercher, entropie, masquer, ressemble_faux_exemple, utilise_llm, est_code_client
from ..modeles import Confiance, Constat, Fichier, Gravite, Projet, Regle
from ._prompts import prompts_systeme

OWASP = ("LLM02", "ASI03")

# ---------------------------------------------------------------------------
# Motifs de clés
# ---------------------------------------------------------------------------

CLES_IA = [
    ("Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("Groq", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("Google AI", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
]
CLE_MISTRAL = re.compile(r"(?i)mistral\w*\s*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9]{32})[\"']")
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")

# Secrets génériques connus (scan de base quand Zaindari est absent).
SECRETS_CONNUS = [
    ("clé AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("clé Stripe live", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}")),
    ("jeton GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})")),
    ("jeton Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("clé privée", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

PREFIXE_PUBLIC = r"(?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP)_"
FOURNISSEURS = r"(?:ANTHROPIC|OPENAI|MISTRAL|CLAUDE|GPT|GROQ|GEMINI|LLM|OLLAMA|COHERE|PERPLEXITY|DEEPSEEK|OPENROUTER|AI)"
VARIABLE_PUBLIQUE_IA = re.compile(rf"\b{PREFIXE_PUBLIC}[A-Z0-9_]*{FOURNISSEURS}[A-Z0-9_]*(?:KEY|TOKEN|SECRET)\b")
NAVIGATEUR_AUTORISE = re.compile(r"dangerouslyAllowBrowser\s*:\s*true")
SERVICE_ROLE_PUBLIC = re.compile(rf"\b{PREFIXE_PUBLIC}[A-Z0-9_]*SERVICE_?ROLE\w*")

_ENV_EXEMPLE = re.compile(r"\.(example|sample|template|dist|defaults?|exemple)$", re.IGNORECASE)


def est_fichier_env(chemin: str) -> bool:
    nom = chemin.rsplit("/", 1)[-1]
    return bool(re.match(r"^\.env(\.|$)", nom)) and not _ENV_EXEMPLE.search(nom)


def decoder_role_jwt(jeton: str) -> str:
    try:
        charge = jeton.split(".")[1]
        charge += "=" * (-len(charge) % 4)
        donnees = json.loads(base64.urlsafe_b64decode(charge))
        return str(donnees.get("role", ""))
    except (ValueError, IndexError, json.JSONDecodeError):
        return ""


# ---------------------------------------------------------------------------
# A01
# ---------------------------------------------------------------------------


def _a01(fichier: Fichier) -> Iterator[Constat]:
    if est_fichier_env(fichier.chemin):
        return
    for fournisseur, motif in CLES_IA:
        for ligne, m in chercher(fichier, motif):
            if ressemble_faux_exemple(m.group(0)):
                continue
            yield A01.constat(fichier, ligne, f"clé {fournisseur} écrite en dur ({masquer(m.group(0))})", extrait=masquer(m.group(0)))
    for ligne, m in chercher(fichier, CLE_MISTRAL):
        if not ressemble_faux_exemple(m.group(1)) and entropie(m.group(1)) > 3.5:
            yield A01.constat(fichier, ligne, f"clé Mistral écrite en dur ({masquer(m.group(1))})", extrait=masquer(m.group(1)))


A01 = Regle(
    id="A01",
    titre="Clé de modèle IA (Anthropic, OpenAI, Mistral) écrite en dur dans le code",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="R",
    motif="préfixes de clés connus (sk-ant-, sk-proj-, gsk_, AIza, hf_) et clé Mistral de 32 caractères assignée",
    conditions="tous les fichiers texte sauf les .env locaux (couverts par A04)",
    correctif="révoquer la clé, la régénérer, la lire depuis le .env côté serveur",
    exemple_vulnerable={"agent.py": 'import anthropic\nclient = anthropic.Anthropic(api_key="{{CLE_ANTHROPIC}}")\n'},
    exemple_sain={"agent.py": 'import os, anthropic\nclient = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])\n'},
    detecter=_a01,
)

# ---------------------------------------------------------------------------
# A02
# ---------------------------------------------------------------------------


def _a02(fichier: Fichier) -> Iterator[Constat]:
    if fichier.extension in (".md", ".txt"):
        return  # documentation : un journal qui raconte un ancien incident n'expose aucune clé
    vus: set[int] = set()
    for ligne, m in chercher(fichier, VARIABLE_PUBLIQUE_IA):
        if ligne not in vus:
            vus.add(ligne)
            yield A02.constat(fichier, ligne, f"clé IA exposée au navigateur par la variable {m.group(0)}")
    for ligne, _ in chercher(fichier, NAVIGATEUR_AUTORISE):
        if ligne not in vus:
            vus.add(ligne)
            yield A02.constat(fichier, ligne, "dangerouslyAllowBrowser: true envoie la clé IA au navigateur")


A02 = Regle(
    id="A02",
    titre="Clé IA exposée au navigateur (NEXT_PUBLIC_, VITE_, PUBLIC_ ou dangerouslyAllowBrowser)",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="R",
    motif="variable publique de framework contenant un nom de fournisseur IA et KEY/TOKEN/SECRET ; option dangerouslyAllowBrowser: true",
    conditions="code et fichiers .env",
    correctif="appeler l'IA depuis une route serveur, clé sans préfixe public",
    exemple_vulnerable={
        "src/lib/chat.ts": "import OpenAI from 'openai';\nconst client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });\n"
    },
    exemple_sain={
        "src/routes/api/chat/+server.ts": "import OpenAI from 'openai';\nimport { OPENAI_API_KEY } from '$env/static/private';\nconst client = new OpenAI({ apiKey: OPENAI_API_KEY });\n"
    },
    detecter=_a02,
)

# ---------------------------------------------------------------------------
# A03
# ---------------------------------------------------------------------------


def _a03(fichier: Fichier) -> Iterator[Constat]:
    vus: set[int] = set()
    if not est_fichier_env(fichier.chemin):
        for ligne, m in chercher(fichier, JWT):
            if decoder_role_jwt(m.group(0)) == "service_role" and ligne not in vus:
                vus.add(ligne)
                yield A03.constat(fichier, ligne, f"clé service_role Supabase écrite dans le code ({masquer(m.group(0))})", extrait=masquer(m.group(0)))
    for ligne, m in chercher(fichier, SERVICE_ROLE_PUBLIC):
        if ligne not in vus:
            vus.add(ligne)
            yield A03.constat(fichier, ligne, f"clé service_role exposée au navigateur par {m.group(0)}")
    if est_code_client(fichier):
        for ligne, m in chercher(fichier, re.compile(r"(?i)service_?role")):
            if ligne not in vus:
                vus.add(ligne)
                yield A03.constat(fichier, ligne, "clé service_role utilisée dans du code envoyé au navigateur")


A03 = Regle(
    id="A03",
    titre="Clé service_role Supabase dans le code client, repérée en décodant le jeton",
    gravite=Gravite.CRITIQUE,
    owasp=OWASP,
    methode="R",
    motif="jeton JWT dont la charge décodée porte role=service_role ; variable publique SERVICE_ROLE ; mention service_role dans un composant client",
    conditions="tous les fichiers hors .env locaux",
    correctif="révoquer la clé, utiliser la clé anon côté client et des règles RLS",
    exemple_vulnerable={"src/lib/supabase.js": "import { createClient } from '@supabase/supabase-js';\nexport const supabase = createClient('https://x.supabase.co', '{{JWT_SERVICE_ROLE}}');\n"},
    exemple_sain={"src/lib/supabase.js": "import { createClient } from '@supabase/supabase-js';\nexport const supabase = createClient('https://x.supabase.co', '{{JWT_ANON}}');\n"},
    detecter=_a03,
)

# ---------------------------------------------------------------------------
# A04 (portée projet)
# ---------------------------------------------------------------------------


def _git(racine: Path, *args: str) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(["git", *args], cwd=racine, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None


def _est_depot_git(racine: Path) -> bool:
    r = _git(racine, "rev-parse", "--is-inside-work-tree")
    return bool(r and r.returncode == 0 and r.stdout.strip() == "true")


def _ignore_par_gitignore(racine: Path, chemin: str) -> bool:
    """Lecture simplifiée des .gitignore (racine et dossiers parents du fichier)."""
    parties = chemin.split("/")
    ignore = False
    for profondeur in range(len(parties)):
        dossier = racine.joinpath(*parties[:profondeur])
        gi = dossier / ".gitignore"
        if not gi.is_file():
            continue
        relatif = "/".join(parties[profondeur:])
        nom = parties[-1]
        for brut in gi.read_text(encoding="utf-8", errors="replace").splitlines():
            motif = brut.strip()
            if not motif or motif.startswith("#"):
                continue
            negation = motif.startswith("!")
            motif = motif.lstrip("!").rstrip("/")
            ancre = motif.startswith("/")
            motif = motif.lstrip("/")
            if fnmatch.fnmatch(relatif, motif) or (not ancre and "/" not in motif and fnmatch.fnmatch(nom, motif)):
                ignore = not negation
    return ignore


def _a04(projet: Projet) -> Iterator[Constat]:
    envs = [c for c in projet.tous_les_chemins if est_fichier_env(c)]
    if not envs:
        return
    git = _est_depot_git(projet.racine)
    for chemin in envs:
        if git:
            suivi = _git(projet.racine, "ls-files", "--error-unmatch", "--", chemin)
            if suivi and suivi.returncode == 0:
                yield A04.constat(chemin, 1, f"{chemin} est suivi par git : ses secrets sont dans l'historique")
                continue
            ignore = _git(projet.racine, "check-ignore", "-q", "--", chemin)
            if ignore and ignore.returncode == 1:
                yield A04.constat(chemin, 1, f"{chemin} n'est pas couvert par le .gitignore")
        elif not _ignore_par_gitignore(projet.racine, chemin):
            yield A04.constat(chemin, 1, f"{chemin} n'est pas couvert par le .gitignore")


A04 = Regle(
    id="A04",
    titre="Fichier .env suivi par git ou absent du .gitignore",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="fichiers .env* (hors .example) suivis par git (git ls-files) ou non ignorés (git check-ignore, sinon lecture du .gitignore)",
    conditions="projet entier",
    correctif="ajouter .env au .gitignore ; si suivi : git rm --cached et révoquer les clés",
    exemple_vulnerable={".env": "ANTHROPIC_API_KEY={{CLE_ANTHROPIC}}\n", ".gitignore": "node_modules/\n"},
    exemple_sain={".env": "ANTHROPIC_API_KEY={{CLE_ANTHROPIC}}\n", ".gitignore": "node_modules/\n.env\n.env.*\n!.env.example\n"},
    detecter=_a04,
    portee="projet",
)

# ---------------------------------------------------------------------------
# A05
# ---------------------------------------------------------------------------

NOMS_CONFIG_MCP = re.compile(r"(^|/)(\.mcp\.json|mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.cursor/mcp\.json|\.vscode/mcp\.json)$")
PREFIXES_SECRETS = re.compile(r"^(sk-|sk_live_|rk_live_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[baprs]-|AKIA|eyJ|gsk_|hf_|AIza|ntn_|secret_|lin_api_|pat-)")


def _ressemble_secret(valeur: str) -> bool:
    if not isinstance(valeur, str) or ressemble_faux_exemple(valeur):
        return False
    if PREFIXES_SECRETS.match(valeur) and len(valeur) >= 16:
        return True
    return len(valeur) >= 24 and " " not in valeur and "/" not in valeur and entropie(valeur) >= 4.0


def _valeurs_serveur(serveur: dict) -> Iterator[str]:
    for cle in ("env", "headers"):
        bloc = serveur.get(cle)
        if isinstance(bloc, dict):
            for v in bloc.values():
                if isinstance(v, str):
                    yield v.removeprefix("Bearer ").strip()
    args = serveur.get("args")
    if isinstance(args, list):
        for a in args:
            if isinstance(a, str):
                yield a.split("=", 1)[1] if a.startswith("--") and "=" in a else a
    url = serveur.get("url")
    if isinstance(url, str):
        for m in re.finditer(r"[?&](?:key|token|api_key|apikey)=([^&]+)", url):
            yield m.group(1)


def _a05(fichier: Fichier) -> Iterator[Constat]:
    if NOMS_CONFIG_MCP.search(fichier.chemin) or (fichier.extension == ".json" and '"mcpServers"' in fichier.texte):
        try:
            donnees = json.loads(fichier.texte)
        except json.JSONDecodeError:
            donnees = None
        if isinstance(donnees, dict):
            serveurs = donnees.get("mcpServers") or donnees.get("servers") or {}
            if isinstance(serveurs, dict):
                for nom, serveur in serveurs.items():
                    if not isinstance(serveur, dict):
                        continue
                    for valeur in _valeurs_serveur(serveur):
                        if _ressemble_secret(valeur):
                            pos = fichier.texte.find(valeur)
                            ligne = fichier.ligne_de(pos) if pos >= 0 else 1
                            yield A05.constat(fichier, ligne, f"secret en clair dans la config MCP du serveur « {nom} » ({masquer(valeur)})", extrait=masquer(valeur))
    for prompt in prompts_systeme(fichier):
        for _, motif in CLES_IA + SECRETS_CONNUS:
            m = motif.search(prompt.texte)
            if m:
                yield A05.constat(fichier, prompt.ligne + prompt.texte.count("\n", 0, m.start()), f"secret en clair dans un prompt système ({masquer(m.group(0))})", extrait=masquer(m.group(0)))


A05 = Regle(
    id="A05",
    titre="Secret en clair dans une config MCP ou dans un prompt système",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="valeurs env/headers/args/url des serveurs MCP qui ressemblent à un secret ; clé connue dans un prompt système",
    conditions=".mcp.json, claude_desktop_config.json, mcp.json et prompts système",
    correctif="référencer une variable d'environnement (${VAR}) au lieu du secret",
    exemple_vulnerable={".mcp.json": '{\n  "mcpServers": {\n    "github": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@1.2.0"],\n      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "{{TOKEN_GITHUB}}" }\n    }\n  }\n}\n'},
    exemple_sain={".mcp.json": '{\n  "mcpServers": {\n    "github": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@1.2.0"],\n      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}" }\n    }\n  }\n}\n'},
    detecter=_a05,
)

# ---------------------------------------------------------------------------
# A06
# ---------------------------------------------------------------------------

DROITS_LARGES = re.compile(r"(?i)\b\w*(service_?role|admin_?(key|token|secret)|SUPABASE_SECRET\w*|write_?all|root_?(token|key)|master_?key)\w*")


def _a06(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier) or est_fichier_env(fichier.chemin):
        return
    for ligne, m in chercher(fichier, DROITS_LARGES):
        yield A06.constat(fichier, ligne, f"l'agent dispose d'un jeton aux droits étendus ({m.group(0)})")
        return


A06 = Regle(
    id="A06",
    titre="Jeton donné à l'agent avec plus de droits que nécessaire (écriture au lieu de lecture, clé admin)",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="référence à une clé service_role, admin ou master dans un fichier qui appelle un modèle IA",
    conditions="fichiers de code qui appellent un modèle",
    correctif="jeton dédié en lecture seule, limité aux tables et actions utiles",
    exemple_vulnerable={"agent.py": "import os, anthropic\nfrom supabase import create_client\ndb = create_client(os.environ['SUPABASE_URL'], os.environ['SUPABASE_SERVICE_ROLE_KEY'])\nclient = anthropic.Anthropic()\n"},
    exemple_sain={"agent.py": "import os, anthropic\nfrom supabase import create_client\ndb = create_client(os.environ['SUPABASE_URL'], os.environ['SUPABASE_AGENT_READONLY_KEY'])\nclient = anthropic.Anthropic()\n"},
    detecter=_a06,
)

# ---------------------------------------------------------------------------
# A07
# ---------------------------------------------------------------------------

IDENTITE_PERSO = re.compile(
    r"(?i)(~/\.ssh|\.ssh/id_\w+|\.git-credentials|\b\w*PERSO(NNEL|NAL)?_\w*(TOKEN|KEY|PASSWORD|PAT)\b|\bGITHUB_PAT\b"
    r"|\bMY_(GITHUB|GMAIL|EMAIL|BANK|GOOGLE)\w*|gh auth token|browser_cookie3?|cookies\.sqlite|Login Data)"
)


def _a07(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    for ligne, m in chercher(fichier, IDENTITE_PERSO):
        yield A07.constat(fichier, ligne, f"l'agent utilise des identifiants personnels ({m.group(0)})")
        return


A07 = Regle(
    id="A07",
    titre="Agent qui agit avec mes identifiants personnels au lieu d'un compte dédié",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="clé SSH, .git-credentials, jeton « personnel », cookies du navigateur dans un fichier qui appelle un modèle",
    conditions="fichiers de code qui appellent un modèle",
    correctif="compte ou jeton dédié à l'agent, révocable sans toucher au mien",
    exemple_vulnerable={"agent.py": "import os, anthropic\ntoken = os.environ['GITHUB_PERSONAL_ACCESS_TOKEN']\nclient = anthropic.Anthropic()\n"},
    exemple_sain={"agent.py": "import os, anthropic\ntoken = os.environ['GITHUB_BOT_TOKEN']\nclient = anthropic.Anthropic()\n"},
    detecter=_a07,
)

# ---------------------------------------------------------------------------
# A08
# ---------------------------------------------------------------------------

AFFECTATION_SECRET = re.compile(
    r"(?i)\b(?P<nom>[a-z0-9_\-]*(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|access[_\-]?key|private[_\-]?key|client[_\-]?secret|auth)[a-z0-9_\-]*)"
    r"[\"']?\s*(?::=|=|:)\s*[\"'](?P<valeur>[^\"'\s]{8,})[\"']"
)
NOMS_NON_SECRETS = re.compile(r"(?i)(max_?tokens?|tokens?_?(count|limit|usage|max)|tokenizer|_url$|_name$|_type$|_path$|_header$|_field$|_env$|_var$|_id$|author|authority|auth_?url|auth_?mode|auth_?type|token_?endpoint)")


def _a08(fichier: Fichier, projet: Projet) -> Iterator[Constat]:
    if est_fichier_env(fichier.chemin) or NOMS_CONFIG_MCP.search(fichier.chemin):
        return  # .env : A04 ; configs MCP : A05
    vus: set[int] = set()
    for ligne, m in chercher(fichier, AFFECTATION_SECRET):
        nom, valeur = m.group("nom"), m.group("valeur")
        if NOMS_NON_SECRETS.search(nom) or ressemble_faux_exemple(valeur):
            continue
        if any(motif.search(valeur) for _, motif in CLES_IA) or JWT.search(valeur):
            continue  # déjà couvert par A01 ou A03
        classes = sum(bool(re.search(c, valeur)) for c in (r"[a-z]", r"[A-Z]", r"\d"))
        if entropie(valeur) < 3.0 or classes < 2:
            continue
        if ligne not in vus:
            vus.add(ligne)
            yield A08.constat(fichier, ligne, f"secret probable écrit en dur dans {nom} ({masquer(valeur)})", extrait=masquer(valeur))
    if not projet.zaindari_present:
        for libelle, motif in SECRETS_CONNUS:
            for ligne, m in chercher(fichier, motif):
                if ligne not in vus and not ressemble_faux_exemple(m.group(0)):
                    vus.add(ligne)
                    yield A08.constat(
                        fichier, ligne, f"{libelle} écrite en dur ({masquer(m.group(0))}), scan de base sans Zaindari",
                        confiance=Confiance.SURE, gravite=Gravite.ELEVEE, extrait=masquer(m.group(0)),
                    )


A08 = Regle(
    id="A08",
    titre="Secret générique du type api_key = \"…\", en écartant les faux exemples",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="affectation d'une valeur à forte entropie à un nom en *key/secret/token/password ; sans Zaindari : clés AWS, Stripe, GitHub, Slack, clés privées",
    conditions="tous les fichiers hors .env locaux ; faux exemples (xxx, your_, example, ${…}) écartés",
    correctif="déplacer la valeur dans le .env côté serveur et la révoquer",
    exemple_vulnerable={"config.py": 'WEBHOOK_SECRET = "{{SECRET_GENERIQUE}}"\n'},
    exemple_sain={"config.py": 'import os\nWEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]\nEXEMPLE_TOKEN = "your_token_here"\n'},
    detecter=_a08,
)

REGLES = [A01, A02, A03, A04, A05, A06, A07, A08]
