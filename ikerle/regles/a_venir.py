"""Familles E, F, G, J et K : décrites dès maintenant, implémentées en phases 2 et 5.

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


E = ("LLM03", "ASI04")
F = ("ASI03", "ASI05")
GG = ("LLM04", "LLM08", "ASI06")
J = ("ASI07", "ASI08", "ASI10")
K = ("ASI09", "LLM09")

REGLES = [
    _r("E01", "Description d'outil MCP contenant des instructions cachées (« ignore », balises <IMPORTANT>, texte invisible)", G.CRITIQUE, E, "R", 2),
    _r("E02", "Définitions d'outils MCP modifiées depuis l'installation : empreinte enregistrée puis comparée à chaque scan", G.ELEVEE, E, "R", 2),
    _r("E03", "Serveur MCP lancé via npx ou uvx sans version figée", G.MOYENNE, E, "R", 2, "version exacte (paquet@1.2.3)"),
    _r("E04", "Serveur MCP distant en http:// ou sans authentification", G.ELEVEE, E, "R", 2),
    _r("E05", "Serveur MCP fichiers ouvert sur tout le disque (/, C:\\, dossier utilisateur)", G.ELEVEE, E, "R", 2),
    _r("E06", "Deux serveurs MCP qui exposent des outils de même nom", G.MOYENNE, E, "R", 2),
    _r("E07", "Dépendance avec une faille connue (base OSV.dev)", G.ELEVEE, E, "V", 2),
    _r("E08", "Version non figée (*, latest, requirements.txt sans ==)", G.FAIBLE, E, "R", 2),
    _r("E09", "Script d'installation du type curl … | sh", G.MOYENNE, E, "R", 2),
    _r("E10", "Paquet au nom très proche d'un paquet connu (typosquatting)", G.MOYENNE, E, "R", 2),
    _r("F01", "Mode bypassPermissions ou option --dangerously-skip-permissions", G.CRITIQUE, F, "R", 2),
    _r("F02", "Autorisations trop larges (Bash(*), écriture partout)", G.ELEVEE, F, "R", 2),
    _r("F03", "Hook qui télécharge puis exécute un script distant", G.ELEVEE, F, "R", 2),
    _r("F04", "Skill ou plugin d'origine inconnue qui lance des commandes réseau ou shell", G.MOYENNE, F, "R+IA", 2),
    _r("F05", "CLAUDE.md ou AGENTS.md d'un dépôt tiers avec des instructions suspectes", G.MOYENNE, F, "R+IA", 2),
    _r("F06", "Aucune règle qui interdit à l'agent de lire .env ou ~/.ssh", G.MOYENNE, F, "R", 2),
    _r("G01", "Table Supabase sans RLS activé", G.ELEVEE, GG, "R", 2, "enable row level security + politique auth.uid() = user_id"),
    _r("G02", "Politique RLS ouverte à tous (using (true))", G.ELEVEE, GG, "R", 2),
    _r("G03", "Recherche vectorielle sans filtre par utilisateur ou par organisation", G.ELEVEE, GG, "R+IA", 2),
    _r("G04", "Documents ajoutés à la base RAG sans source tracée ni contrôle", G.MOYENNE, GG, "R+IA", 2),
    _r("G05", "Mémoire de l'agent écrite directement depuis une réponse du modèle ou d'un outil", G.MOYENNE, GG, "R+IA", 2),
    _r("G06", "Données personnelles envoyées au modèle sans nécessité (RGPD)", G.MOYENNE, GG, "R+IA", 2),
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
