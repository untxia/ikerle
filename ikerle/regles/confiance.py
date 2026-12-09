"""Famille K : confiance humain-agent et désinformation (ASI09, LLM09)."""

from __future__ import annotations

import ast
import re
from typing import Iterator

from ..analyse import appels, chercher, nom_appel, utilise_llm
from ..modeles import Constat, Fichier, Gravite, Regle
from ._prompts import prompts_systeme
from .outils import OUTIL_SENSIBLE, manipule_agent

OWASP = ("ASI09", "LLM09")

# ---------------------------------------------------------------------------
# K01
# ---------------------------------------------------------------------------

DEMANDES_ACCORD = {"input", "confirm", "demander_accord", "ask_user", "request_approval", "demander_confirmation", "click.confirm",
                   "typer.confirm", "Confirm.ask"}
CONFIRMATION_FIXE_JS = re.compile(
    r"\b(window\.confirm|confirm|demanderAccord|askUser|requestApproval)\s*\(\s*(['\"])([^'\"$`{}+]*)\2\s*\)")


def _k01(fichier: Fichier) -> Iterator[Constat]:
    if not manipule_agent(fichier) or not OUTIL_SENSIBLE.search(fichier.texte):
        return
    if fichier.est_python and fichier.ast is not None:
        for c in appels(fichier.ast):
            if nom_appel(c) in DEMANDES_ACCORD and c.args and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str):
                yield K01.constat(fichier, c.lineno, f"confirmation fixe « {c.args[0].value[:60]} » : l'action réelle n'est pas montrée")
    elif fichier.est_js:
        for ligne, m in chercher(fichier, CONFIRMATION_FIXE_JS):
            yield K01.constat(fichier, ligne, f"confirmation fixe « {m.group(3)[:60]} » : l'action réelle n'est pas montrée")


K01 = Regle(
    id="K01",
    titre="Demande de confirmation qui n'affiche pas le détail réel de l'action (destinataire, montant, fichier)",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="input(), confirm(), demander_accord()… avec un texte fixe, dans un fichier d'agent qui a des outils sensibles",
    conditions="fichiers d'agent qui envoient, paient, suppriment ou publient",
    correctif="afficher le détail réel dans la confirmation : destinataire, montant, fichier, avant/après",
    exemple_vulnerable={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef send_email(destinataire: str, sujet: str, corps: str) -> str:\n    if input("Confirmer l\'envoi ? (o/n) ") != "o":\n        return "refusé"\n    smtp.send(destinataire, sujet, corps)\n    return "envoyé"\n'},
    exemple_sain={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef send_email(destinataire: str, sujet: str, corps: str) -> str:\n    if input(f"Envoyer à {destinataire} : {sujet} ? (o/n) ") != "o":\n        return "refusé"\n    smtp.send(destinataire, sujet, corps)\n    return "envoyé"\n'},
    detecter=_k01,
)

# ---------------------------------------------------------------------------
# K02
# ---------------------------------------------------------------------------

VALIDATION_AUTO = re.compile(
    r"""(?i)(auto_?approve\w*["']?\s*[=:]\s*(True|true|\[)|always_?approve\s*[=:]\s*(True|true)|"""
    r"""require_?approval["']?\s*[=:]\s*["']?(never|False|false)\b|needsApproval\s*:\s*false|approval_?mode["']?\s*[=:]\s*["'](never|auto|full[-_]auto)["']|"""
    r"""human_in_the_loop\s*=\s*False|skip_?confirm\w*\s*[=:]\s*(True|true)|interrupt_before\s*=\s*\[\s*\]|--yolo\b|dangerously_?auto)""")


def _k02(fichier: Fichier) -> Iterator[Constat]:
    if not (manipule_agent(fichier) or fichier.extension in (".json", ".yaml", ".yml", ".toml")):
        return
    for ligne, m in chercher(fichier, VALIDATION_AUTO):
        yield K02.constat(fichier, ligne, f"actions validées automatiquement ({m.group(0).strip()[:50]})")


K02 = Regle(
    id="K02",
    titre="Validation automatique des actions sensibles",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R",
    motif="auto_approve=True, autoApprove: [...], require_approval='never', needsApproval: false, approval_mode='auto', interrupt_before=[]",
    conditions="code d'agent et fichiers de configuration (JSON, YAML, TOML)",
    correctif="garder la validation humaine pour toute action sensible ; n'auto-valider que la lecture",
    exemple_vulnerable={"agent.py": 'from agents import Agent, HostedMCPTool\n\nagent = Agent(\n    name="compta",\n    tools=[HostedMCPTool(tool_config={"type": "mcp", "server_label": "banque", "require_approval": "never"})],\n)\n'},
    exemple_sain={"agent.py": 'from agents import Agent, HostedMCPTool\n\nagent = Agent(\n    name="compta",\n    tools=[HostedMCPTool(tool_config={"type": "mcp", "server_label": "banque", "require_approval": "always"})],\n)\n'},
    detecter=_k02,
)

# ---------------------------------------------------------------------------
# K03
# ---------------------------------------------------------------------------

SUJET_CHIFFRE = re.compile(r"(?i)\b(devis|tarifs?|prix|price|pricing|quote|estimation|chiffrage|recherche|research|veille)\b")
EXIGE_SOURCE = re.compile(r"(?i)(sources?\b|citation|cite\b|citer|références?|reference|url|lien|link|je ne sais pas|n'invente)")


def _k03(fichier: Fichier) -> Iterator[Constat]:
    if not utilise_llm(fichier):
        return
    for prompt in prompts_systeme(fichier):
        if SUJET_CHIFFRE.search(prompt.texte) and not EXIGE_SOURCE.search(prompt.texte):
            yield K03.constat(fichier, prompt.ligne, "agent de devis ou de recherche sans consigne de citer ses sources")
            return


K03 = Regle(
    id="K03",
    titre="Prix ou faits présentés sans source par un agent de devis ou de recherche",
    gravite=Gravite.FAIBLE,
    owasp=OWASP,
    methode="R+IA",
    motif="prompt système qui parle de devis, prix, tarifs ou recherche sans demander de source, de lien ni d'aveu d'ignorance",
    conditions="fichiers qui appellent un modèle",
    correctif="exiger une source (lien, document, grille tarifaire) pour chaque prix ou fait, et « je ne sais pas » sinon",
    exemple_vulnerable={"devis.py": 'import anthropic\nclient = anthropic.Anthropic()\nSYSTEM = "Tu prépares les devis de l\'entreprise de plomberie : donne un prix pour chaque intervention."\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=600, system=SYSTEM, messages=[{"role": "user", "content": demande}])\n'},
    exemple_sain={"devis.py": 'import anthropic\nclient = anthropic.Anthropic()\nSYSTEM = "Tu prépares les devis de l\'entreprise de plomberie : chaque prix vient de la grille tarifaire fournie, cite la ligne source ; sinon réponds que tu ne sais pas."\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=600, system=SYSTEM, messages=[{"role": "user", "content": demande}])\n'},
    detecter=_k03,
)

REGLES = [K01, K02, K03]
