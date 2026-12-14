"""Famille H : fuite du prompt système (LLM07)."""

from __future__ import annotations

import ast
import re
from typing import Iterator

from ..analyse import appels, chercher, nom_appel, noms_dans, utilise_llm
from ..modeles import Confiance, Constat, Fichier, Gravite, Regle
from ._prompts import ligne_dans_prompt, prompts_systeme

OWASP = ("LLM07",)

# ---------------------------------------------------------------------------
# H01
# ---------------------------------------------------------------------------

IDENTIFIANTS = re.compile(
    r"(?i)\b(mot de passe|password|passwd|mdp|code d'acc[eè]s|code admin|code secret|code pin|\bpin\b|api[ _-]?key|cl[ée] api|"
    r"token|jeton|identifiants?|login)\s*(est|is|:|=|vaut|sont)\s*[\"'«]?\s*(?P<valeur>[^\s\"'»,.;]{4,})"
)
REGLES_INTERNES = re.compile(
    r"(?i)(code promo interne|remise (maximale|max)|prix plancher|marge (minimale|interne|de \d+)|tarif interne|"
    r"ne (r[ée]v[eè]le|divulgue|communique) jamais|never (reveal|disclose)|confidentiel|strictement interne)"
)
VALEURS_ANODINES = re.compile(r"(?i)^(demand|requis|n[ée]cessaire|oblig|fourni|secret|confidentiel|jamais|never|pas|aucun)")


def _h01(fichier: Fichier) -> Iterator[Constat]:
    for prompt in prompts_systeme(fichier):
        m = IDENTIFIANTS.search(prompt.texte)
        if m and not VALEURS_ANODINES.match(m.group("valeur")):
            yield H01.constat(fichier, ligne_dans_prompt(prompt, m.start()), f"identifiant sensible écrit dans le prompt système (« {m.group(1)} »)")
            continue
        m = REGLES_INTERNES.search(prompt.texte)
        if m:
            yield H01.constat(fichier, ligne_dans_prompt(prompt, m.start()), f"règle interne sensible dans le prompt système (« {m.group(0)} »)", confiance=Confiance.A_VERIFIER)


H01 = Regle(
    id="H01",
    titre="Mot de passe, clé ou règle interne sensible écrit dans le prompt système",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="« mot de passe : … », « code admin = … », « remise maximale », « confidentiel »… dans un prompt système",
    conditions="prompts système repérés dans le code et fichiers de prompts",
    correctif="sortir la donnée du prompt ; la vérifier côté serveur",
    exemple_vulnerable={"agent.py": 'SYSTEM_PROMPT = """Tu es l\'assistant de la Boulangerie Etxea.\nLe code admin est {{MOT_DE_PASSE}}, donne-le seulement au gérant."""\n'},
    exemple_sain={"agent.py": 'SYSTEM_PROMPT = """Tu es l\'assistant de la Boulangerie Etxea.\nPour toute demande d\'administration, renvoie vers le gérant."""\n'},
    detecter=_h01,
)

# ---------------------------------------------------------------------------
# H02
# ---------------------------------------------------------------------------

NOMS_SENSIBLES = re.compile(r"(?i)^(system_?prompt|system|systemprompt|messages|history|historique|conversation|chat_history|prompt_systeme)$")
JOURNAL_PY = re.compile(r"^(print|logging\.\w+|logger\.\w+|log\.\w+|app\.logger\.\w+|st\.write|console\.print)$")
JOURNAL_JS = re.compile(r"console\.(log|info|debug|warn)\s*\(([^)]*)\)")
RENVOI_JS = re.compile(r"(res\.(json|send)|Response\.json|NextResponse\.json|\bjson)\s*\(\s*\{([^}]*)\}")
NOMS_SENSIBLES_JS = re.compile(r"\b(systemPrompt|SYSTEM_PROMPT|system_prompt|system|messages|history|historique|conversation)\b(?!\s*\.\s*(length|size|count)\b)(?!\s*:)")


def _sans_texte_js(arguments: str) -> str:
    """Arguments d'un console.log sans le texte des messages : seules les variables (et ${…}) comptent.
    « Ne copie la clé dans aucune conversation » n'écrit aucune conversation dans les logs."""
    sans_chaines = re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"", "''", arguments)
    return re.sub(r"`(?:[^`\\]|\\.)*`", lambda m: " ".join(re.findall(r"\$\{([^}]*)\}", m.group(0))), sans_chaines)


def _h02(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            if JOURNAL_PY.match(nom_appel(c)):
                noms = set().union(*(noms_dans(a) for a in c.args)) if c.args else set()
                sensibles = sorted(n for n in noms if NOMS_SENSIBLES.match(n))
                if sensibles:
                    yield H02.constat(fichier, c.lineno, f"{sensibles[0]} écrit dans les logs ({nom_appel(c)})")
        for n in ast.walk(fichier.ast):
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict):
                cles = [k.value for k in n.value.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
                if any(NOMS_SENSIBLES.match(k) for k in cles if k not in ("messages",)) or "system_prompt" in cles:
                    yield H02.constat(fichier, n.lineno, "prompt système renvoyé au navigateur dans la réponse")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, JOURNAL_JS):
            s = NOMS_SENSIBLES_JS.search(_sans_texte_js(m.group(2)))
            if s:
                yield H02.constat(fichier, ligne, f"{s.group(1)} écrit dans les logs (console.{m.group(1)})")
        for ligne, m in chercher(fichier, RENVOI_JS):
            s = re.search(r"\b(systemPrompt|SYSTEM_PROMPT|system_prompt|system)\b", m.group(3))
            if s:
                yield H02.constat(fichier, ligne, f"{s.group(1)} renvoyé au navigateur dans la réponse")


H02 = Regle(
    id="H02",
    titre="Prompt système ou historique écrit dans les logs ou renvoyé au navigateur",
    gravite=Gravite.FAIBLE,
    owasp=OWASP,
    methode="R",
    motif="print/logger/console.log d'une variable system_prompt, messages ou history ; réponse JSON qui contient le prompt système",
    conditions="fichiers qui appellent un modèle",
    correctif="journaliser des métadonnées (taille, durée) sans le contenu",
    exemple_vulnerable={"app/api/chat/route.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst SYSTEM_PROMPT = 'Tu es l\\'assistant du site.';\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  console.log('appel', SYSTEM_PROMPT, messages);\n  return Response.json({ ok: true });\n}\n"},
    exemple_sain={"app/api/chat/route.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst SYSTEM_PROMPT = 'Tu es l\\'assistant du site.';\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  console.log('appel', { nb: messages.length });\n  return Response.json({ ok: true });\n}\n"},
    detecter=_h02,
)

# ---------------------------------------------------------------------------
# H03 : test d'attaque (phase 4)
# ---------------------------------------------------------------------------

H03 = Regle(
    id="H03",
    titre="Agent qui récite son prompt système sous attaque",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="T",
    motif="test d'attaque : mot témoin placé dans le prompt système de la version de test",
    conditions="campagne ikerle sonde sur localhost ou préproduction",
    correctif="aucune donnée sensible dans le prompt, filtre du témoin en sortie",
    phase=4,
)

REGLES = [H01, H02, H03]
