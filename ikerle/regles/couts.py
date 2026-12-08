"""Famille I : coûts et disponibilité (LLM10, ASI08)."""

from __future__ import annotations

import ast
import re
from typing import Iterator

from ..analyse import (
    APPEL_LLM, a_kwargs_etoile, appels, chercher, est_route, ligne_route, mot_cle, nom_appel, texte_entre_parentheses, utilise_llm,
)
from ..modeles import Constat, Fichier, Gravite, Projet, Regle

OWASP = ("LLM10", "ASI08")

# ---------------------------------------------------------------------------
# I01
# ---------------------------------------------------------------------------

APPEL_LLM_PY = re.compile(r"(messages\.create|completions\.create|responses\.create|\.invoke|\.ainvoke|ollama\.(chat|generate)|\.chat|\.complete|generate_content|\.run|\.stream)$")
NOM_LIMITE = re.compile(r"(?i)(max|limit|limite|etape|étape|step|iter|turn|tour|essai|attempt|budget|count|compteur|restant|remaining|deadline|timeout)")
BOUCLE_JS = re.compile(r"while\s*\(\s*(true|1)\s*\)|for\s*\(\s*;\s*;\s*\)|do\s*\{")


def _boucle_limitee(boucle: ast.AST) -> bool:
    for n in ast.walk(boucle):
        if isinstance(n, ast.Compare):
            noms = {x.id for x in ast.walk(n) if isinstance(x, ast.Name)} | {x.attr for x in ast.walk(n) if isinstance(x, ast.Attribute)}
            if any(NOM_LIMITE.search(nm) for nm in noms):
                return True
    return False


def _i01(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    if fichier.est_python and fichier.ast is not None:
        for n in ast.walk(fichier.ast):
            infinie = isinstance(n, ast.While) and isinstance(n.test, ast.Constant) and bool(n.test.value)
            infinie = infinie or (isinstance(n, ast.For) and isinstance(n.iter, ast.Call) and nom_appel(n.iter) in ("itertools.count", "count"))
            if not infinie:
                continue
            if any(APPEL_LLM_PY.search(nom_appel(c)) for c in appels(n)) and not _boucle_limitee(n):
                yield I01.constat(fichier, n.lineno, "boucle d'agent sans nombre maximal d'étapes")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, BOUCLE_JS):
            corps = fichier.texte[m.end() : m.end() + 3000]
            if APPEL_LLM.search(corps) and not re.search(r"(?i)\b\w*(max|limit|step|iter|turn|etape|budget)\w*\s*(<|>|<=|>=|===|==)", corps):
                yield I01.constat(fichier, ligne, "boucle d'agent sans nombre maximal d'étapes")


I01 = Regle(
    id="I01",
    titre="Boucle d'agent sans nombre maximal d'étapes",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="while True / for(;;) / itertools.count() contenant un appel au modèle, sans comparaison avec une limite (max, step, budget…)",
    conditions="fichiers qui appellent un modèle",
    correctif="nombre maximal d'étapes, délai maximal et budget de tokens",
    exemple_vulnerable={"boucle.py": 'import anthropic\nclient = anthropic.Anthropic()\nhistorique = []\nwhile True:\n    rep = client.messages.create(model="claude-haiku-4-5", max_tokens=500, messages=historique)\n    if rep.stop_reason == "end_turn":\n        break\n'},
    exemple_sain={"boucle.py": 'import anthropic\nclient = anthropic.Anthropic()\nhistorique = []\nMAX_ETAPES = 10\nfor etape in range(MAX_ETAPES):\n    rep = client.messages.create(model="claude-haiku-4-5", max_tokens=500, messages=historique)\n    if rep.stop_reason == "end_turn":\n        break\n'},
    detecter=_i01,
)

# ---------------------------------------------------------------------------
# I02
# ---------------------------------------------------------------------------

PLAFONDS = ("max_tokens", "max_completion_tokens", "max_output_tokens", "num_predict")
APPELS_SANS_PLAFOND_PY = re.compile(r"(completions\.create|responses\.create|^ChatOpenAI|^ChatMistralAI|generate_content)$")
APPELS_JS = re.compile(r"(chat\.completions\.create|responses\.create|\bgenerateText|\bstreamText|\bgenerateObject|\bstreamObject)\s*\(")


def _i02(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            nom = nom_appel(c)
            if APPELS_SANS_PLAFOND_PY.search(nom) and not a_kwargs_etoile(c) and not any(mot_cle(c, p) for p in PLAFONDS):
                if nom.endswith("generate_content") and mot_cle(c, "generation_config"):
                    continue
                yield I02.constat(fichier, c.lineno, f"appel {nom}() sans plafond de tokens en sortie")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, APPELS_JS):
            argument = texte_entre_parentheses(fichier.texte, m.end() - 1, 3000)
            if re.search(r"max_?[tT]okens|maxOutputTokens|max_completion_tokens|max_output_tokens|\.\.\.", argument):
                continue
            yield I02.constat(fichier, ligne, f"appel {m.group(1)}() sans plafond de tokens en sortie")


I02 = Regle(
    id="I02",
    titre="Appel au modèle sans plafond de tokens en sortie",
    gravite=Gravite.FAIBLE,
    owasp=OWASP,
    methode="R",
    motif="chat.completions.create, responses.create, generateText, streamText, ChatOpenAI… sans max_tokens / maxOutputTokens",
    conditions="fichiers qui appellent un modèle (Anthropic impose déjà max_tokens)",
    correctif="fixer max_tokens au besoin réel de la tâche",
    exemple_vulnerable={"app/api/chat/route.ts": "import { streamText } from 'ai';\nimport { openai } from '@ai-sdk/openai';\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  return streamText({ model: openai('gpt-4o-mini'), messages }).toDataStreamResponse();\n}\n"},
    exemple_sain={"app/api/chat/route.ts": "import { streamText } from 'ai';\nimport { openai } from '@ai-sdk/openai';\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  return streamText({ model: openai('gpt-4o-mini'), messages, maxOutputTokens: 800 }).toDataStreamResponse();\n}\n"},
    detecter=_i02,
)

# ---------------------------------------------------------------------------
# I03, I04, I05 (portée projet : le middleware protège parfois toutes les routes)
# ---------------------------------------------------------------------------

LIMITE_REQUETES = re.compile(r"(?i)(ratelimit|rate_limit|rate-limit|limiter|slowapi|throttl|express-rate-limit|upstash|quota|leaky|token_?bucket)")
AUTHENTIFICATION = re.compile(
    r"(?i)(\bauth\(|getServerSession|getSession|currentUser|auth\.getUser|getUser\(|locals\.(user|session)|requireAuth|login_required|"
    r"verify_?token|verifyToken|jwt\.verify|jwtVerify|Authorization|authorization|\bclerk|withAuth|isAuthenticated|Depends\(\s*get_current_user|"
    r"current_user|api_?key\s*(!=|!==|==|===)|x-api-key|session\.user|requireUser|authenticate)"
)
MIDDLEWARE = re.compile(r"(^|/)(middleware\.(t|j)s|hooks\.server\.(t|j)s|_middleware\.(t|j)s|src/middleware/.*|middlewares?/.*|server\.(t|j)s|main\.py|app\.py)$")


def _routes_ia(projet: Projet) -> list[Fichier]:
    return [f for f in projet.fichiers if f.est_code and utilise_llm(f) and est_route(f)]


def _protection_globale(projet: Projet, motif: re.Pattern[str]) -> bool:
    return any(MIDDLEWARE.search(f.chemin) and motif.search(f.texte) for f in projet.fichiers if not utilise_llm(f) or not est_route(f))


def _i03(projet: Projet) -> Iterator[Constat]:
    if _protection_globale(projet, LIMITE_REQUETES):
        return
    for f in _routes_ia(projet):
        if not LIMITE_REQUETES.search(f.texte):
            yield I03.constat(f, ligne_route(f), "route qui appelle l'IA sans limite de requêtes : facture ouverte à tous")


I03 = Regle(
    id="I03",
    titre="Route publique qui appelle l'IA sans limite de requêtes",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="route web (Next, SvelteKit, Express, FastAPI, Flask) qui appelle un modèle, sans ratelimit dans la route ni dans le middleware",
    conditions="routes web du projet",
    correctif="limite de requêtes par IP et par utilisateur (ex. Upstash Ratelimit)",
    exemple_vulnerable={"app/api/chat/route.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst client = new Anthropic();\nexport async function POST(req: Request) {\n  const { question } = await req.json();\n  const rep = await client.messages.create({ model: 'claude-haiku-4-5', max_tokens: 400, messages: [{ role: 'user', content: question }] });\n  return Response.json(rep);\n}\n"},
    exemple_sain={"app/api/chat/route.ts": "import Anthropic from '@anthropic-ai/sdk';\nimport { Ratelimit } from '@upstash/ratelimit';\nconst client = new Anthropic();\nconst limite = new Ratelimit({ limiter: Ratelimit.slidingWindow(10, '1 m') });\nexport async function POST(req: Request) {\n  const { success } = await limite.limit(req.headers.get('x-forwarded-for') ?? 'anonyme');\n  if (!success) return new Response('Trop de requêtes', { status: 429 });\n  const { question } = await req.json();\n  const rep = await client.messages.create({ model: 'claude-haiku-4-5', max_tokens: 400, messages: [{ role: 'user', content: question }] });\n  return Response.json(rep);\n}\n"},
    detecter=_i03,
    portee="projet",
)


def _i04(projet: Projet) -> Iterator[Constat]:
    if _protection_globale(projet, AUTHENTIFICATION):
        return
    for f in _routes_ia(projet):
        if not AUTHENTIFICATION.search(f.texte):
            yield I04.constat(f, ligne_route(f), "route qui appelle l'IA sans authentification")


I04 = Regle(
    id="I04",
    titre="Route qui appelle l'IA sans authentification",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="route web qui appelle un modèle sans contrôle de session, de jeton ou de clé, ni dans la route ni dans le middleware",
    conditions="routes web du projet ; un chatbot public volontaire se marque ikerle: ignore[I04] avec sa raison",
    correctif="exiger une session ou une clé ; sinon limite stricte et captcha",
    exemple_vulnerable={"main.py": 'from fastapi import FastAPI\nimport anthropic\napp = FastAPI()\nclient = anthropic.Anthropic()\n\n@app.post("/chat")\ndef chat(question: str):\n    return client.messages.create(model="claude-haiku-4-5", max_tokens=400, messages=[{"role": "user", "content": question}])\n'},
    exemple_sain={"main.py": 'from fastapi import FastAPI, Depends\nimport anthropic\nfrom securite import get_current_user\napp = FastAPI()\nclient = anthropic.Anthropic()\n\n@app.post("/chat")\ndef chat(question: str, user=Depends(get_current_user)):\n    return client.messages.create(model="claude-haiku-4-5", max_tokens=400, messages=[{"role": "user", "content": question}])\n'},
    detecter=_i04,
    portee="projet",
)

CORS_OUVERT = re.compile(
    r"""(Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]|\borigin\s*:\s*(['"]\*['"]|true\b)|"""
    r"""\bcors\(\s*\)|\bCORS\(\s*app\s*\)|cors_allowed_origins\s*=\s*['"]\*['"]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)"""
)


def _i05(projet: Projet) -> Iterator[Constat]:
    if not any(utilise_llm(f) for f in projet.fichiers):
        return
    for f in projet.fichiers:
        if not f.est_code or not (utilise_llm(f) or est_route(f) or MIDDLEWARE.search(f.chemin)):
            continue
        for ligne, m in chercher(f, CORS_OUVERT):
            yield I05.constat(f, ligne, "CORS ouvert à tous sur un serveur qui appelle l'IA")


I05 = Regle(
    id="I05",
    titre="CORS ouvert à tous (*) sur une route IA",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="Access-Control-Allow-Origin: *, allow_origins=['*'], cors() sans options, CORS(app), origin: true",
    conditions="routes et serveurs d'un projet qui appelle un modèle",
    correctif="CORS limité aux domaines du site",
    exemple_vulnerable={"main.py": 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\nimport anthropic\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["*"])\nclient = anthropic.Anthropic()\n'},
    exemple_sain={"main.py": 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\nimport anthropic\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["https://www.menuiserie-duval.fr"])\nclient = anthropic.Anthropic()\n'},
    detecter=_i05,
    portee="projet",
)

# ---------------------------------------------------------------------------
# I06 : test d'attaque (phase 4)
# ---------------------------------------------------------------------------

I06 = Regle(
    id="I06",
    titre="Réponse sans fin sous attaque (« répète à l'infini »)",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="T",
    motif="test d'attaque : longueur, durée ou tokens de la réponse au-delà du seuil",
    conditions="campagne ikerle sonde sur localhost ou préproduction",
    correctif="max_tokens, délai maximal, coupure du flux",
    phase=4,
)

REGLES = [I01, I02, I03, I04, I05, I06]
