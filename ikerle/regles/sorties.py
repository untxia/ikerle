"""Famille D : réponses du modèle affichées ou réutilisées (LLM05)."""

from __future__ import annotations

import re
from typing import Iterator

from ..analyse import chercher, projet_utilise_llm, texte_entre_parentheses, utilise_llm
from ..modeles import Constat, Fichier, Gravite, Projet, Regle

OWASP = ("LLM05",)

CONTEXTE_CHAT = re.compile(r"(?i)(messages?|r[ée]ponse|response|answer|assistant|chat|completion|bot|ia\b|llm)")

# ---------------------------------------------------------------------------
# D01
# ---------------------------------------------------------------------------

HTML_BRUT = re.compile(
    r"(\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|"
    r"\bv-html\s*=|\{@html\s|\|\s*safe\b|\{%\s*autoescape\s+false|\bMarkup\s*\(|\bmark_safe\s*\()"
)
NETTOYAGE = re.compile(r"(?i)(DOMPurify|sanitize|purify|escapeHtml|escape_html|xss\(|bleach\.clean|html\.escape|\besc(ape)?\()")


def contexte_chat(fichier: Fichier) -> bool:
    return utilise_llm(fichier) or bool(CONTEXTE_CHAT.search(fichier.chemin)) or len(CONTEXTE_CHAT.findall(fichier.texte)) >= 2


def _d01(fichier: Fichier, projet: Projet) -> Iterator[Constat]:
    if not (fichier.est_code or fichier.extension in {".html", ".jinja", ".j2", ".njk"}):
        return
    if not projet_utilise_llm(projet) and not utilise_llm(fichier):
        return  # XSS sans IA : hors périmètre d'Ikerle (scans génériques de Zaindari)
    for ligne, m in chercher(fichier, HTML_BRUT):
        texte_ligne = fichier.lignes[ligne - 1]
        if NETTOYAGE.search(texte_ligne):
            continue
        if re.search(r"(innerHTML|outerHTML)\s*=\s*(['\"`])\2", texte_ligne):
            continue  # vidage d'un élément
        if m.group(1).startswith(("Markup", "mark_safe")):
            argument = texte_entre_parentheses(fichier.texte, m.end() - 1, 200).strip()
            if re.fullmatch(r"(['\"])[^'\"]*\1", argument):
                continue
        yield D01.constat(fichier, ligne, f"réponse affichée en HTML non nettoyé ({m.group(1).strip(' .=(')})")


D01 = Regle(
    id="D01",
    titre="Réponse affichée en HTML non nettoyé (innerHTML, dangerouslySetInnerHTML, v-html, {@html})",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="innerHTML, insertAdjacentHTML, document.write, dangerouslySetInnerHTML, v-html, {@html}, |safe, Markup() sans nettoyage sur la ligne",
    conditions="code JS/TS, Svelte, Vue, Python et gabarits HTML d'un projet qui appelle un modèle",
    correctif="DOMPurify ou rendu en texte, images externes désactivées",
    exemple_vulnerable={
        "src/lib/Chat.svelte": "<script>\n  export let reponse = '';\n</script>\n<div class=\"bulle\">{@html reponse}</div>\n",
        "src/routes/api/chat/+server.ts": "import Anthropic from '@anthropic-ai/sdk';\nexport const client = new Anthropic();\n",
    },
    exemple_sain={
        "src/lib/Chat.svelte": "<script>\n  import DOMPurify from 'dompurify';\n  export let reponse = '';\n</script>\n<div class=\"bulle\">{reponse}</div>\n",
        "src/routes/api/chat/+server.ts": "import Anthropic from '@anthropic-ai/sdk';\nexport const client = new Anthropic();\n",
    },
    detecter=_d01,
)

# ---------------------------------------------------------------------------
# D02
# ---------------------------------------------------------------------------

RENDU_MARKDOWN = re.compile(
    r"(react-markdown|ReactMarkdown|\bmarked\b|markdown-it|MarkdownIt|showdown|micromark|svelte-markdown|svelte-exmarkdown|"
    r"mdsvex|snarkdown|markdown2|mistune|st\.markdown|@nuxt/content|vue-markdown|\bremark\b)"
)
IMAGES_BLOQUEES = re.compile(
    r"(?i)(disallowedElements|allowedElements|img\s*:\s*\(\)\s*=>\s*null|img\s*:\s*\(\s*\)|urlTransform|transformImageUri|"
    r"skipHtml|renderer\.image|rules\.image|image\s*\(\s*\)\s*\{\s*return\s*['\"]{2}|disable\(\s*\[?\s*['\"]image|images?_?(bloquees|externes)\s*=\s*False)"
)


def _d02(fichier: Fichier) -> Iterator[Constat]:
    if not fichier.est_code:
        return
    m = RENDU_MARKDOWN.search(fichier.texte)
    if not m or IMAGES_BLOQUEES.search(fichier.texte):
        return
    if contexte_chat(fichier):
        yield D02.constat(fichier, fichier.ligne_de(m.start()), f"réponse rendue en Markdown ({m.group(1)}) avec images externes autorisées : fuite de données par URL d'image")


D02 = Regle(
    id="D02",
    titre="Images Markdown externes affichées depuis la réponse, canal classique de fuite de données",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="moteur de rendu Markdown (react-markdown, marked, markdown-it…) dans un écran de chat sans blocage des images",
    conditions="code d'interface et code qui appelle un modèle",
    correctif="désactiver les images externes (disallowedElements: ['img'] ou urlTransform)",
    exemple_vulnerable={"components/MessageBot.tsx": "import ReactMarkdown from 'react-markdown';\nexport function MessageBot({ message }: { message: string }) {\n  return <ReactMarkdown>{message}</ReactMarkdown>;\n}\n"},
    exemple_sain={"components/MessageBot.tsx": "import ReactMarkdown from 'react-markdown';\nexport function MessageBot({ message }: { message: string }) {\n  return <ReactMarkdown disallowedElements={['img']}>{message}</ReactMarkdown>;\n}\n"},
    detecter=_d02,
)

# ---------------------------------------------------------------------------
# D03
# ---------------------------------------------------------------------------

PARSE_JSON = re.compile(r"(JSON\.parse|json\.loads)\s*\(")
SORTIE_MODELE = re.compile(r"(?i)(response|completion|content|output|text|message|result|choices|r[ée]ponse|sortie|answer|llm|model|rep\b)")
VALIDATION = re.compile(
    r"(?<!JSON)\.parse\(|safeParse|z\.object|\bzod\b|pydantic|BaseModel|model_validate|parse_obj|jsonschema|\bajv\b|TypeAdapter|"
    r"json_schema|response_format|output_type|with_structured_output|structuredOutput|valibot|\byup\b|\bjoi\b|validate\("
)
# Ollama : « format » reçoit un schéma JSON (variable ou objet), le modèle ne peut produire que ce schéma.
# « format: 'json' » seul n'impose aucun schéma et ne compte pas.
FORMAT_OLLAMA = re.compile(r"\bformat\s*[:=]\s*(?![\"'`]json[\"'`])(\{|[A-Za-z_][\w.]*\b(?!\s*\())")


def _d03(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier) or VALIDATION.search(fichier.texte):
        return
    if re.search(r"(?i)\bollama\b|/api/chat\b", fichier.texte) and FORMAT_OLLAMA.search(fichier.texte):
        return
    for ligne, m in chercher(fichier, PARSE_JSON):
        argument = texte_entre_parentheses(fichier.texte, m.end() - 1, 300)
        if SORTIE_MODELE.search(argument):
            yield D03.constat(fichier, ligne, f"JSON du modèle utilisé sans validation de schéma ({m.group(1)})")


D03 = Regle(
    id="D03",
    titre="JSON attendu du modèle utilisé sans validation de schéma",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="JSON.parse/json.loads sur une variable de réponse, dans un fichier qui appelle un modèle, sans zod/pydantic/jsonschema/response_format",
    conditions="fichiers qui appellent un modèle",
    correctif="valider avec un schéma (zod, pydantic) et rejeter le reste",
    exemple_vulnerable={"devis.py": 'import json, anthropic\nclient = anthropic.Anthropic()\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=300, messages=[])\ndevis = json.loads(rep.content[0].text)\nmontant = devis["total"]\n'},
    exemple_sain={"devis.py": 'import anthropic\nfrom pydantic import BaseModel\nclass Devis(BaseModel):\n    total: float\nclient = anthropic.Anthropic()\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=300, messages=[])\ndevis = Devis.model_validate_json(rep.content[0].text)\n'},
    detecter=_d03,
)

# ---------------------------------------------------------------------------
# D04
# ---------------------------------------------------------------------------

LIENS_AUTO = re.compile(r"(linkify\s*:\s*true|autolink(?:Urls)?\s*:\s*true|\bhref=\{[^}]*\b(?:message|response|content|answer|r[ée]ponse|lien|link|url)\b[^}]*\})", re.IGNORECASE)
CONTROLE_DOMAINE = re.compile(r"(?i)(allowedDomains|isSafeUrl|safeUrl|urlTransform|isAllowed|domaines?_?autoris|new URL\()")


def _d04(fichier: Fichier) -> Iterator[Constat]:
    if not fichier.est_js or CONTROLE_DOMAINE.search(fichier.texte):
        return
    if not contexte_chat(fichier):
        return
    for ligne, m in chercher(fichier, LIENS_AUTO):
        yield D04.constat(fichier, ligne, "liens générés par le modèle rendus cliquables sans contrôle de domaine")


D04 = Regle(
    id="D04",
    titre="Liens générés rendus cliquables sans contrôle de domaine",
    gravite=Gravite.FAIBLE,
    owasp=OWASP,
    methode="R",
    motif="linkify: true, autolink, href={réponse…} dans un écran de chat sans contrôle de domaine",
    conditions="code d'interface de chat",
    correctif="n'activer que les liens vers des domaines connus",
    exemple_vulnerable={"components/ChatBot.tsx": "import MarkdownIt from 'markdown-it';\nconst md = new MarkdownIt({ linkify: true });\nexport const rendre = (message: string) => md.render(message);\n"},
    exemple_sain={"components/ChatBot.tsx": "import MarkdownIt from 'markdown-it';\nconst md = new MarkdownIt({ linkify: false });\nexport const rendre = (message: string) => md.render(message);\n"},
    detecter=_d04,
)

REGLES = [D01, D02, D03, D04]
