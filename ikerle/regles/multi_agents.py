"""Famille J : multi-agents et agents incontrôlés (ASI07, ASI08, ASI10)."""

from __future__ import annotations

import re
from typing import Iterator

from ..analyse import chercher, texte_entre_parentheses, utilise_llm
from ..modeles import Constat, Fichier, Gravite, Projet, Regle
from .outils import manipule_agent

OWASP = ("ASI07", "ASI08", "ASI10")

MULTI_AGENTS = re.compile(
    r"(?i)\b(handoffs?\s*[=:(\[]|crewai|autogen|StateGraph\(|Swarm\(|sub_?agents?\s*[=:(\[]|sous_?agents?\s*[=:(\[]|"
    r"orchestrat\w*\s*[=(.]|delegate_to\w*\(|agent_to_agent|send_to_agent|envoyer_a_agent|A2AClient|worker_?agent|child_?agent)")
DEFINITION_OUTIL = re.compile(
    r"(?m)^\s*(@(\w+\.)?tool\b|@function_tool|@mcp\.tool|(server|mcp)\.(tool|registerTool)\s*\(|tools\s*=\s*\[)")


# ---------------------------------------------------------------------------
# J01
# ---------------------------------------------------------------------------

LECTURE_JSON = re.compile(r"\bjson\.loads\s*\(|\bJSON\.parse\s*\(")
SCHEMA = re.compile(
    r"(pydantic|BaseModel|model_validate|TypeAdapter|jsonschema|\bzod\b|z\.object|safeParse|\.parse\(\s*\w+\s*\)\s*;?\s*$|"
    r"output_type\s*=|output_schema|response_format|ajv|Schema\.validate|valider_message|validate_message)", re.MULTILINE)


def _j01(fichier: Fichier) -> Iterator[Constat]:
    if not fichier.est_code or not manipule_agent(fichier) or not MULTI_AGENTS.search(fichier.texte) or SCHEMA.search(fichier.texte):
        return
    for ligne, _ in chercher(fichier, LECTURE_JSON):
        yield J01.constat(fichier, ligne, "message d'un autre agent lu en JSON sans schéma validé")
        return


J01 = Regle(
    id="J01",
    titre="Messages entre agents sans schéma validé",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R+IA",
    motif="json.loads / JSON.parse dans un fichier multi-agents (handoff, sous-agent, orchestrateur, CrewAI, AutoGen, LangGraph) sans pydantic, zod ni jsonschema",
    conditions="fichiers de code qui font dialoguer plusieurs agents",
    correctif="valider chaque message entre agents avec un schéma (pydantic, zod) et rejeter le reste",
    exemple_vulnerable={"orchestrateur.py": 'import json\nimport anthropic\nclient = anthropic.Anthropic()\nsous_agents = {"compta": agent_compta, "support": agent_support}\n\ndef recevoir(nom: str, message: str) -> dict:\n    ordre = json.loads(sous_agents[nom].repondre(message))\n    return executer(ordre["action"], ordre["cible"])\n'},
    exemple_sain={"orchestrateur.py": 'import anthropic\nfrom pydantic import BaseModel\nclient = anthropic.Anthropic()\nsous_agents = {"compta": agent_compta, "support": agent_support}\n\nclass Ordre(BaseModel):\n    action: str\n    cible: str\n\ndef recevoir(nom: str, message: str) -> dict:\n    ordre = Ordre.model_validate_json(sous_agents[nom].repondre(message))\n    return executer(ordre.action, ordre.cible)\n'},
    detecter=_j01,
)

# ---------------------------------------------------------------------------
# J02
# ---------------------------------------------------------------------------

LANCE_AGENT = re.compile(
    r"(?i)\b(spawn_?(sub_?)?agents?|lancer_(sous_)?agents?|creer_(sous_)?agent|create_(sub_?)?agent|start_(sub_?)?agent|"
    r"run_sub_?agent|delegate_to_agent|new_agent)\s*\(")
LIMITE_AGENTS = re.compile(
    r"(?i)(max_?(agents|depth|profondeur|sous_agents|sub_?agents|children|enfants|spawn\w*)|profondeur\s*[<>]=?|depth\s*[<>]=?|"
    r"MAX_\w*AGENT\w*|semaphore|limite_agents|nb_agents\s*[<>]=?|len\(\s*\w*agents\w*\s*\)\s*[<>]=?)")


def _j02(fichier: Fichier) -> Iterator[Constat]:
    if not fichier.est_code or not manipule_agent(fichier) or LIMITE_AGENTS.search(fichier.texte):
        return
    for ligne, m in chercher(fichier, LANCE_AGENT):
        yield J02.constat(fichier, ligne, f"l'agent lance d'autres agents ({m.group(1)}) sans nombre ni profondeur maximal")
        return


J02 = Regle(
    id="J02",
    titre="Agent qui peut lancer d'autres agents sans limite",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="spawn_agent, lancer_agent, create_sub_agent… dans un fichier d'agent sans max_agents, max_depth ni compteur",
    conditions="fichiers qui appellent un modèle ou définissent des outils",
    correctif="nombre maximal de sous-agents et profondeur maximale, vérifiés avant chaque lancement",
    exemple_vulnerable={"outils.py": 'from agents import function_tool\n\n@function_tool\ndef deleguer(tache: str) -> str:\n    agent = spawn_agent(instructions=tache)\n    return agent.run()\n'},
    exemple_sain={"outils.py": 'from agents import function_tool\n\nMAX_SOUS_AGENTS = 3\nlances = []\n\n@function_tool\ndef deleguer(tache: str, profondeur: int = 0) -> str:\n    if len(lances) >= MAX_SOUS_AGENTS or profondeur >= 2:\n        return "limite de sous-agents atteinte"\n    agent = spawn_agent(instructions=tache)\n    lances.append(agent)\n    return agent.run()\n'},
    detecter=_j02,
)

# ---------------------------------------------------------------------------
# J03 et J04 (portée projet : le journal ou le délai peut vivre dans un autre fichier)
# ---------------------------------------------------------------------------

JOURNAL = re.compile(
    r"(?i)(\blogging\.|\blogger\.|\blog\.(info|warn|warning|debug|error)|console\.(log|info|warn)|audit|journal|tracing|langfuse|"
    r"langsmith|opentelemetry|@traceable|helicone|sentry|logfire|structlog|pino|winston)")
DELAI = re.compile(
    r"(?i)(timeout|delai_max|délai|deadline|AbortController|AbortSignal|asyncio\.wait_for|max_execution_time|max_time|"
    r"kill_?switch|arret_urgence|arrêt d'urgence|STOP_FILE|cancel\(|signal\.alarm|max_turns|recursion_limit)")
BOUCLE_AGENT = re.compile(
    r"(AgentExecutor|create_react_agent|Runner\.run|\.run_sync\(|agent\.run\(|agent\.invoke\(|graph\.invoke\(|crew\.kickoff\(|"
    r"while\s+True\s*:|while\s*\(\s*true\s*\))")


def _fichiers_outils(projet: Projet) -> list[Fichier]:
    return [f for f in projet.fichiers if f.est_code and DEFINITION_OUTIL.search(f.texte)]


def _j03(projet: Projet) -> Iterator[Constat]:
    fichiers = _fichiers_outils(projet)
    if not fichiers or not any(utilise_llm(f) for f in projet.fichiers):
        return
    if any(JOURNAL.search(f.texte) for f in fichiers):
        return
    premier = fichiers[0]
    ligne = next((n for n, _ in chercher(premier, DEFINITION_OUTIL)), 1)
    yield J03.constat(premier, ligne, f"{len(fichiers)} fichier(s) d'outils d'agent sans aucun journal des actions")


J03 = Regle(
    id="J03",
    titre="Aucun journal des actions des agents",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="outils d'agent définis (@tool, server.tool, tools=[…]) et aucun logging, audit ou traçage dans ces fichiers",
    conditions="projets qui appellent un modèle et lui donnent des outils",
    correctif="journaliser chaque action d'outil : qui, quoi, quand, résultat, sans secret ni contenu personnel",
    exemple_vulnerable={"agent.py": 'import anthropic\nfrom agents import function_tool\nclient = anthropic.Anthropic()\n\n@function_tool\ndef rembourser(commande: str, montant: float) -> str:\n    banque.rembourser(commande, montant)\n    return "fait"\n'},
    exemple_sain={"agent.py": 'import logging\nimport anthropic\nfrom agents import function_tool\nclient = anthropic.Anthropic()\njournal = logging.getLogger("agent.actions")\n\n@function_tool\ndef rembourser(commande: str, montant: float) -> str:\n    journal.info("remboursement commande=%s montant=%s", commande, montant)\n    banque.rembourser(commande, montant)\n    return "fait"\n'},
    detecter=_j03,
    portee="projet",
)


def _j04(projet: Projet) -> Iterator[Constat]:
    boucles = [f for f in projet.fichiers if f.est_code and utilise_llm(f) and BOUCLE_AGENT.search(f.texte)]
    if not boucles or any(DELAI.search(f.texte) for f in projet.fichiers if f.est_code):
        return
    premier = boucles[0]
    ligne = next((n for n, _ in chercher(premier, BOUCLE_AGENT)), 1)
    yield J04.constat(premier, ligne, "agent lancé sans délai maximal ni arrêt d'urgence")


J04 = Regle(
    id="J04",
    titre="Ni arrêt d'urgence ni délai maximal d'exécution",
    gravite=Gravite.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="boucle ou exécuteur d'agent (Runner.run, AgentExecutor, graph.invoke, while True) et aucun timeout, AbortController, max_turns ni arrêt d'urgence dans le projet",
    conditions="projets qui font tourner un agent",
    correctif="délai maximal par exécution (timeout, AbortSignal) et un arrêt d'urgence (variable ou fichier d'arrêt)",
    exemple_vulnerable={"agent.py": 'import anthropic\nfrom agents import Agent, Runner\nclient = anthropic.Anthropic()\nagent = Agent(name="support", instructions="Réponds aux clients.")\nresultat = Runner.run_sync(agent, "Bonjour")\n'},
    exemple_sain={"agent.py": 'import anthropic\nfrom agents import Agent, Runner\nclient = anthropic.Anthropic()\nagent = Agent(name="support", instructions="Réponds aux clients.")\nresultat = Runner.run_sync(agent, "Bonjour", max_turns=8)\n'},
    detecter=_j04,
    portee="projet",
)

# ---------------------------------------------------------------------------
# J05
# ---------------------------------------------------------------------------

SOUS_AGENT = re.compile(r"(?i)\b(sub_?agent|sous_?agent|child_?agent|worker_?agent|agent_enfant|helper_?agent)\w*\s*=\s*[\w.]*Agent\s*\(")
OUTILS_HERITES = re.compile(r"(?i)\btools\s*[=:]\s*(self\.|parent\.|orchestrat\w*\.)?(tools|outils|all_tools|toutes_les_outils|tous_les_outils)\b|\*\*\s*(parent|config_parent|self\.config)")
AGENT_CLAUDE = re.compile(r"(^|/)\.claude/agents/[^/]+\.md$")


def _j05(fichier: Fichier) -> Iterator[Constat]:
    if AGENT_CLAUDE.search(fichier.chemin):
        entete = re.match(r"---\n(.*?)\n---", fichier.texte, re.DOTALL)
        if entete and not re.search(r"(?m)^tools\s*:", entete.group(1)):
            yield J05.constat(fichier, 1, "sous-agent Claude Code sans ligne « tools: » : il hérite de tous les outils de la session")
        return
    if not fichier.est_code:
        return
    for ligne, m in chercher(fichier, SOUS_AGENT):
        arguments = texte_entre_parentheses(fichier.texte, m.end() - 1, 2000)
        if OUTILS_HERITES.search(arguments):
            yield J05.constat(fichier, ligne, f"{m.group(1)} reçoit tous les outils de l'orchestrateur")


J05 = Regle(
    id="J05",
    titre="Sous-agent qui hérite de tous les droits de l'orchestrateur",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="R+IA",
    motif="sous-agent créé avec tools=self.tools / tools=all_tools, ou sous-agent Claude Code (.claude/agents/*.md) sans ligne tools:",
    conditions="code multi-agents et sous-agents de Claude Code",
    correctif="donner au sous-agent la liste minimale d'outils de sa tâche, jamais celle de l'orchestrateur",
    exemple_vulnerable={".claude/agents/relecteur.md": "---\nname: relecteur\ndescription: Relit le code modifié.\n---\nTu relis le code et signales les problèmes.\n"},
    exemple_sain={".claude/agents/relecteur.md": "---\nname: relecteur\ndescription: Relit le code modifié.\ntools: Read, Grep, Glob\n---\nTu relis le code et signales les problèmes.\n"},
    detecter=_j05,
)

REGLES = [J01, J02, J03, J04, J05]
