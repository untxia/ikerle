"""Catalogue des vérifications : 67 règles réparties en 11 familles (A à K)."""

from __future__ import annotations

from ..modeles import Regle
from . import claude_code, confiance, couts, dependances, donnees, fuite, injection, mcp, multi_agents, outils, secrets, sorties

FAMILLES = {
    "A": "Secrets et identités des agents",
    "B": "Injection de prompt et détournement d'objectif",
    "C": "Outils et pouvoir d'agir",
    "D": "Réponses du modèle affichées ou réutilisées",
    "E": "MCP et chaîne d'approvisionnement",
    "F": "Claude Code et poste de développement",
    "G": "Mémoire, RAG et données",
    "H": "Fuite du prompt système",
    "I": "Coûts et disponibilité",
    "J": "Multi-agents et agents incontrôlés",
    "K": "Confiance humain-agent et désinformation",
    "V": "Règles issues de la veille (sur ce poste)",
}

CATALOGUE: list[Regle] = sorted(
    secrets.REGLES + injection.REGLES + outils.REGLES + sorties.REGLES + fuite.REGLES + couts.REGLES
    + mcp.REGLES + dependances.REGLES + claude_code.REGLES + donnees.REGLES + multi_agents.REGLES + confiance.REGLES,
    key=lambda r: r.id,
)
PAR_ID: dict[str, Regle] = {r.id: r for r in CATALOGUE}


def regles_actives() -> list[Regle]:
    """Règles dont la détection tourne déjà (fixes et heuristiques, hors tests d'attaque)."""
    return [r for r in CATALOGUE if r.active]
