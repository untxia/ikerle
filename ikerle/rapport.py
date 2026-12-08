"""Rapports : court (pour Claude Code), Markdown (complet) et JSON (pour Zaindari)."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .modeles import Confiance, Gravite
from .moteur import Resultat
from .regles import CATALOGUE, PAR_ID

PLURIELS = {
    Gravite.CRITIQUE: ("critique", "critiques"),
    Gravite.ELEVEE: ("élevée", "élevées"),
    Gravite.MOYENNE: ("moyenne", "moyennes"),
    Gravite.FAIBLE: ("faible", "faibles"),
}


def _resume(resultat: Resultat) -> str:
    compte = resultat.compte()
    total = len(resultat.ouverts)
    if total == 0:
        detail = "aucune faille ouverte"
    else:
        morceaux = [f"{n} {PLURIELS[g][n > 1]}" for g, n in compte.items() if n]
        detail = f"{total} faille{'s' if total > 1 else ''} ({', '.join(morceaux)})"
    return f"score {resultat.score}/100 · {detail} · {resultat.nb_fichiers} fichiers · {resultat.tokens} token · {resultat.duree:.1f} s"


def court(resultat: Resultat) -> str:
    """Une ligne par faille : ``CRITIQUE C02 src/agent.py:42 message → correctif``."""
    lignes = [f"Ikerle · {_resume(resultat)}"]
    for c in resultat.ouverts:
        suffixe = " [à vérifier]" if c.confiance == Confiance.A_VERIFIER else ""
        lignes.append(f"{c.gravite.etiquette} {c.regle} {c.chemin}:{c.ligne} {c.message} → {c.correctif}{suffixe}")
    if resultat.ignores:
        lignes.append(f"{len(resultat.ignores)} alerte(s) ignorée(s) avec raison : voir le rapport Markdown.")
    for a in resultat.avertissements:
        lignes.append(f"! {a}")
    return "\n".join(lignes)


def markdown(resultat: Resultat) -> str:
    compte = resultat.compte()
    lignes = [
        "# Rapport Ikerle",
        "",
        f"Projet `{resultat.racine.name}` · {resultat.date} · Ikerle {__version__}",
        "",
        f"**Score : {resultat.score}/100** (objectif 90 avant toute mise en ligne) · {resultat.nb_fichiers} fichiers · "
        f"{len(resultat.regles_appliquees)} règles · {resultat.tokens} token · {resultat.duree:.1f} s",
        "",
        "| Gravité | Failles ouvertes | Points retirés |",
        "| --- | --- | --- |",
    ]
    for g in Gravite:
        lignes.append(f"| {g.libelle.capitalize()} | {compte[g]} | {compte[g] * g.points} |")
    lignes += ["", "## Failles ouvertes", ""]
    if not resultat.ouverts:
        lignes.append("Aucune faille ouverte.")
    else:
        lignes += ["| Gravité | Règle | Emplacement | Faille | Correctif proposé | Confiance |", "| --- | --- | --- | --- | --- | --- |"]
        for c in resultat.ouverts:
            regle = PAR_ID.get(c.regle)
            owasp = ", ".join(regle.owasp) if regle else ""
            message = c.message.replace("|", "\\|")
            correctif = c.correctif.replace("|", "\\|")
            lignes.append(
                f"| {c.gravite.libelle} | {c.regle} ({owasp}) | `{c.chemin}:{c.ligne}` | {message} | {correctif} | {c.confiance.value} |"
            )
    if resultat.ignores:
        lignes += ["", "## Alertes ignorées", "", "| Règle | Emplacement | Raison |", "| --- | --- | --- |"]
        for c in resultat.ignores:
            lignes.append(f"| {c.regle} | `{c.chemin}:{c.ligne}` | {c.raison_ignore} |")
    en_attente = [r for r in CATALOGUE if not r.active]
    phases = Counter(r.phase for r in en_attente)
    lignes += [
        "",
        "## Vérifications pas encore actives",
        "",
        "; ".join(f"phase {p} : {n} règles" for p, n in sorted(phases.items())) + ". Liste complète : `ikerle regles --toutes`.",
    ]
    if resultat.avertissements:
        lignes += ["", "## Avertissements", ""] + [f"- {a}" for a in resultat.avertissements]
    return "\n".join(lignes) + "\n"


def en_json(resultat: Resultat) -> dict:
    """Export lu par le dashboard de Zaindari."""
    compte = resultat.compte()
    return {
        "outil": "ikerle",
        "version": __version__,
        "projet": resultat.racine.name,
        "date": resultat.date,
        "score": resultat.score,
        "objectif": 90,
        "tokens": resultat.tokens,
        "duree_s": round(resultat.duree, 3),
        "fichiers": resultat.nb_fichiers,
        "compte": {g.libelle: compte[g] for g in Gravite},
        "bloquant_mise_en_ligne": any(c.gravite.rang >= Gravite.ELEVEE.rang for c in resultat.ouverts),
        "failles": [
            {
                "regle": c.regle,
                "titre": PAR_ID[c.regle].titre if c.regle in PAR_ID else "",
                "owasp": list(PAR_ID[c.regle].owasp) if c.regle in PAR_ID else [],
                "gravite": c.gravite.libelle,
                "confiance": c.confiance.value,
                "fichier": c.chemin,
                "ligne": c.ligne,
                "message": c.message,
                "correctif": c.correctif,
                "extrait": c.extrait,
                "ignoree": c.ignore,
                "raison_ignore": c.raison_ignore,
            }
            for c in resultat.constats
        ],
        "avertissements": resultat.avertissements,
    }


def rendre(resultat: Resultat, format_: str) -> str:
    if format_ == "court":
        return court(resultat)
    if format_ == "markdown":
        return markdown(resultat)
    if format_ == "json":
        return json.dumps(en_json(resultat), ensure_ascii=False, indent=2)
    raise ValueError(f"format inconnu : {format_} (court, markdown ou json ; SARIF arrive en phase 2)")
