"""Outils d'analyse communs aux règles : masquage, détection d'appels IA, routes, AST."""

from __future__ import annotations

import ast
import io
import math
import re
import tokenize
from collections import Counter
from typing import Iterator, Optional

from .modeles import Fichier

# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


def masquer(secret: str) -> str:
    """Masque un secret avant tout envoi ou affichage : ``sk-ant-…a4f2``."""
    secret = secret.strip()
    if len(secret) < 12:
        return "****"
    debut = 7 if len(secret) >= 24 else 3
    return f"{secret[:debut]}…{secret[-4:]}"


def entropie(texte: str) -> float:
    """Entropie de Shannon en bits par caractère."""
    if not texte:
        return 0.0
    total = len(texte)
    return -sum(n / total * math.log2(n / total) for n in Counter(texte).values())


MOTS_FAUX_EXEMPLES = (
    "xxx", "your", "votre", "ton_", "example", "exemple", "changeme", "change_me", "placeholder",
    "dummy", "fake", "faux", "test", "sample", "todo", "replace", "remplacer", "insert", "<", ">",
    "${", "{{", "process.env", "os.environ", "getenv", "env(", "****", "...", "…", "redacted",
    "secret_here", "key_here", "mettre", "à_remplir", "a_remplir",
)


# Marques qu'une suite aléatoire ne produit pas : modèle, variable d'environnement, texte masqué.
MARQUES_STRUCTURELLES = ("<", ">", "{{", "${", "process.env", "os.environ", "getenv", "env(", "****", "...", "…")


def ressemble_faux_exemple(valeur: str) -> bool:
    v = valeur.lower()
    if len(valeur) >= 60 and entropie(valeur) >= 4.8 and not any(m in v for m in MARQUES_STRUCTURELLES):
        return False  # vraie clé longue et très aléatoire : « xxx » ou « test » peut y apparaître par hasard
    if any(m in v for m in MOTS_FAUX_EXEMPLES):
        return True
    if len(set(v)) <= 3:  # « aaaaaaaa », « 00000000 »
        return True
    return False


# ---------------------------------------------------------------------------
# Lignes et commentaires
# ---------------------------------------------------------------------------

_COMMENTAIRE = re.compile(r"^\s*(#|//|/\*|\*|<!--|--\s)")


def est_commentaire(ligne: str) -> bool:
    return bool(_COMMENTAIRE.match(ligne))


def chercher(fichier: Fichier, motif: re.Pattern[str]) -> Iterator[tuple[int, re.Match[str]]]:
    """Toutes les correspondances d'un motif, hors lignes de commentaire."""
    for m in motif.finditer(fichier.texte):
        num = fichier.ligne_de(m.start())
        ligne = fichier.lignes[num - 1] if num - 1 < len(fichier.lignes) else ""
        if est_commentaire(ligne):
            continue
        yield num, m


def contient(fichier: Fichier, *motifs: str) -> bool:
    """Le fichier contient-il l'un de ces motifs (regex, insensible à la casse) ?"""
    return any(re.search(m, fichier.texte, re.IGNORECASE) for m in motifs)


def texte_entre_parentheses(texte: str, ouverture: int, maximum: int = 4000) -> str:
    """Texte entre la parenthèse ouvrante à ``ouverture`` et sa fermante (approché)."""
    profondeur = 0
    fin = min(len(texte), ouverture + maximum)
    for i in range(ouverture, fin):
        c = texte[i]
        if c in "([{":
            profondeur += 1
        elif c in ")]}":
            profondeur -= 1
            if profondeur == 0:
                return texte[ouverture + 1 : i]
    return texte[ouverture + 1 : fin]


# ---------------------------------------------------------------------------
# Appels aux modèles IA
# ---------------------------------------------------------------------------

_MOTIFS_LLM = re.compile(
    r"""(
        \banthropic\b | \bAnthropic\s*\( | messages\.create\s*\( | \bopenai\b | \bOpenAI\s*\(
      | chat\.completions | responses\.create | \bgenerateText\s*\( | \bstreamText\s*\(
      | \bgenerateObject\s*\( | \bstreamObject\s*\( | @ai-sdk/ | \bollama\b | \bmistralai\b
      | \bMistral\s*\( | \blangchain | \bChatOpenAI\b | \bChatAnthropic\b | \bChatOllama\b
      | \bllm\.invoke\s*\( | \bgroq\b | \bgoogle\.generativeai\b | \bGoogleGenerativeAI\b
      | /v1/messages | /v1/chat/completions | /api/chat\b | /api/generate\b
    )""",
    re.IGNORECASE | re.VERBOSE,
)

# Appels qui envoient vraiment une requête au modèle.
APPEL_LLM = re.compile(
    r"(messages\.create|completions\.create|responses\.create|generateText|streamText|generateObject|"
    r"streamObject|\.invoke|ollama\.chat|ollama\.generate|client\.chat|chat\.complete|\.chat\.stream|"
    r"generate_content|\.complete\()\s*\(?",
    re.IGNORECASE,
)


# Commentaires JavaScript : blocs /* … */ et lignes qui commencent par // (une URL « http://… » dans un texte reste).
_COMMENTAIRES_JS = re.compile(r"/\*.*?\*/|^[ \t]*//[^\n]*", re.S | re.M)


def _python_sans_texte(texte: str) -> str:
    """Code Python dont les commentaires et les textes sont effacés sur place, sauf les textes qui ressemblent à une
    adresse (« /api/chat ») ; le reste du code garde ses espaces et sa ponctuation.

    Un message ou un libellé qui cite un fournisseur (« Clé API Anthropic » dans un scanner de secrets) ne fait
    pas d'un fichier un agent IA ; un import, un appel ou une URL de modèle, si.
    """
    debuts = [0]
    for ligne in texte.splitlines(keepends=True):
        debuts.append(debuts[-1] + len(ligne))
    caracteres = list(texte)
    texte_fstring = getattr(tokenize, "FSTRING_MIDDLE", -1)
    try:
        for jeton in tokenize.generate_tokens(io.StringIO(texte).readline):
            if jeton.type == tokenize.COMMENT or (jeton.type in (tokenize.STRING, texte_fstring) and "/" not in jeton.string):
                a = debuts[jeton.start[0] - 1] + jeton.start[1]
                b = debuts[jeton.end[0] - 1] + jeton.end[1]
                for i in range(a, min(b, len(caracteres))):
                    if caracteres[i] != "\n":
                        caracteres[i] = " "
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return texte
    return "".join(caracteres)


def utilise_llm(fichier: Fichier) -> bool:
    if fichier._llm is None:
        if not fichier.est_code:
            fichier._llm = False
        else:
            texte = _python_sans_texte(fichier.texte) if fichier.est_python else _COMMENTAIRES_JS.sub(" ", fichier.texte) if fichier.est_js else fichier.texte
            fichier._llm = bool(_MOTIFS_LLM.search(texte))
    return fichier._llm


FICHIER_DE_TEST = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|[._](test|spec)\.[cm]?[jt]sx?$")


def projet_utilise_llm(projet) -> bool:
    """Au moins un fichier du projet, hors tests, appelle un modèle (résultat mis en cache sur le projet).
    Un test qui cite une adresse de chat (sonde, fixture) ne fait pas d'un projet un agent IA."""
    valeur = getattr(projet, "_llm", None)
    if valeur is None:
        valeur = any(utilise_llm(f) for f in projet.fichiers if not FICHIER_DE_TEST.search(f.chemin))
        projet._llm = valeur
    return valeur


def premiere_ligne_appel_llm(fichier: Fichier) -> int:
    m = APPEL_LLM.search(fichier.texte)
    if m:
        return fichier.ligne_de(m.start())
    m = _MOTIFS_LLM.search(fichier.texte)
    return fichier.ligne_de(m.start()) if m else 1


# ---------------------------------------------------------------------------
# Routes web et code client
# ---------------------------------------------------------------------------

_ROUTE_JS = re.compile(
    r"(export\s+(async\s+)?function\s+(POST|GET|PUT|PATCH|DELETE)\b|export\s+const\s+(POST|GET|PUT|PATCH|DELETE)\s*[:=]"
    r"|\b(app|router|server)\.(post|get|put|patch|all|use)\s*\(\s*['\"`]/"
    r"|export\s+default\s+(async\s+)?function\s+handler)"
)
_ROUTE_PY = re.compile(r"@(app|router|api|bp|blueprint)\.(post|get|put|patch|route|api_route|websocket)\s*\(", re.IGNORECASE)


def est_route(fichier: Fichier) -> bool:
    chemin = fichier.chemin.lower()
    if fichier.est_js:
        if re.search(r"(^|/)(api|routes?)/", chemin) and re.search(r"(route|\+server|server)\.(t|j)s$", chemin):
            return True
        if "/pages/api/" in f"/{chemin}":
            return True
        return bool(_ROUTE_JS.search(fichier.texte))
    if fichier.est_python:
        return bool(_ROUTE_PY.search(fichier.texte))
    return False


def ligne_route(fichier: Fichier) -> int:
    for motif in (_ROUTE_JS, _ROUTE_PY):
        m = motif.search(fichier.texte)
        if m:
            return fichier.ligne_de(m.start())
    return premiere_ligne_appel_llm(fichier)


def est_code_client(fichier: Fichier) -> bool:
    """Code envoyé au navigateur (approximation par conventions de frameworks)."""
    chemin = fichier.chemin.lower()
    if not fichier.est_js:
        return False
    if re.search(r"(\.server\.|\+server\.|/api/|/server/|middleware\.|/pages/api/|route\.(t|j)s$)", chemin):
        return False
    if re.search(r"^\s*['\"]use client['\"]", fichier.texte, re.MULTILINE):
        return True
    if fichier.extension in {".svelte", ".vue", ".astro", ".jsx", ".tsx"}:
        return True
    return bool(re.search(r"(^|/)(components|public|static|client|src/lib/components|app/\(.*\))/", chemin))


# ---------------------------------------------------------------------------
# Aides AST Python
# ---------------------------------------------------------------------------


def nom_appel(noeud: ast.Call) -> str:
    """Nom pointé d'un appel : ``subprocess.run``, ``eval``, ``cur.execute``…"""
    parties: list[str] = []
    f = noeud.func
    while isinstance(f, ast.Attribute):
        parties.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parties.append(f.id)
    elif isinstance(f, ast.Call):
        parties.append(nom_appel(f) + "()")
    return ".".join(reversed(parties))


def est_litteral(noeud: Optional[ast.AST]) -> bool:
    """Valeur entièrement constante (chaîne, nombre, liste de constantes)."""
    if noeud is None:
        return True
    if isinstance(noeud, ast.Constant):
        return True
    if isinstance(noeud, (ast.List, ast.Tuple)):
        return all(est_litteral(e) for e in noeud.elts)
    return False


def chaine_dynamique(noeud: Optional[ast.AST]) -> bool:
    """Chaîne construite à partir de variables : f-string, +, %, .format()."""
    if noeud is None:
        return False
    if isinstance(noeud, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in noeud.values)
    if isinstance(noeud, ast.BinOp) and isinstance(noeud.op, (ast.Add, ast.Mod)):
        return not (est_litteral(noeud.left) and est_litteral(noeud.right))
    if isinstance(noeud, ast.Call) and isinstance(noeud.func, ast.Attribute) and noeud.func.attr == "format":
        return True
    return False


def mot_cle(noeud: ast.Call, nom: str) -> Optional[ast.keyword]:
    for k in noeud.keywords:
        if k.arg == nom:
            return k
    return None


def a_kwargs_etoile(noeud: ast.Call) -> bool:
    return any(k.arg is None for k in noeud.keywords)


def appels(arbre: ast.AST) -> Iterator[ast.Call]:
    for n in ast.walk(arbre):
        if isinstance(n, ast.Call):
            yield n


def noms_dans(noeud: ast.AST) -> set[str]:
    """Identifiants et attributs utilisés dans une expression."""
    noms: set[str] = set()
    for n in ast.walk(noeud):
        if isinstance(n, ast.Name):
            noms.add(n.id)
        elif isinstance(n, ast.Attribute):
            noms.add(n.attr)
    return noms
