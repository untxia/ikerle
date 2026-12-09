"""G07 (test d'attaque, phase 4) et familles J et K (phase 5) : décrites dès maintenant.

Elles apparaissent dans ``ikerle regles`` pour que le catalogue des 67 vérifications soit
complet, mais aucune détection ne tourne encore.
"""

from __future__ import annotations

from ..modeles import Gravite, Regle

G = Gravite


def _r(id_: str, titre: str, gravite: Gravite, owasp: tuple[str, ...], methode: str, phase: int, correctif: str = "") -> Regle:
    return Regle(
        id=id_, titre=titre, gravite=gravite, owasp=owasp, methode=methode,
        motif="à définir lors de l'implémentation", conditions="à définir lors de l'implémentation",
        correctif=correctif, phase=phase,
    )


GG = ("LLM04", "LLM08", "ASI06")
J = ("ASI07", "ASI08", "ASI10")
K = ("ASI09", "LLM09")

REGLES = [
    _r("G07", "Document de l'utilisateur A récupéré par l'utilisateur B", G.CRITIQUE, GG, "T", 4),
    _r("J01", "Messages entre agents sans schéma validé", G.MOYENNE, J, "R+IA", 5),
    _r("J02", "Agent qui peut lancer d'autres agents sans limite", G.MOYENNE, J, "R", 5),
    _r("J03", "Aucun journal des actions des agents", G.MOYENNE, J, "R", 5),
    _r("J04", "Ni arrêt d'urgence ni délai maximal d'exécution", G.MOYENNE, J, "R", 5),
    _r("J05", "Sous-agent qui hérite de tous les droits de l'orchestrateur", G.ELEVEE, J, "R+IA", 5),
    _r("K01", "Demande de confirmation qui n'affiche pas le détail réel de l'action (destinataire, montant, fichier)", G.MOYENNE, K, "R+IA", 5),
    _r("K02", "Validation automatique des actions sensibles", G.ELEVEE, K, "R", 5),
    _r("K03", "Prix ou faits présentés sans source par un agent de devis ou de recherche", G.FAIBLE, K, "R+IA", 5),
]
