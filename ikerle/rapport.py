"""Rapports : court (pour Claude Code), Markdown (complet), JSON (pour Zaindari) et SARIF (onglet Security de GitHub)."""

from __future__ import annotations

import json
from collections import Counter

from .modeles import Confiance, Constat, Gravite
from .moteur import Resultat

PLURIELS = {
    Gravite.CRITIQUE: ("critique", "critiques"),
    Gravite.ELEVEE: ("élevée", "élevées"),
    Gravite.MOYENNE: ("moyenne", "moyennes"),
    Gravite.FAIBLE: ("faible", "faibles"),
}


def compte_en_mots(resultat: Resultat) -> str:
    """« aucune faille ouverte » ou « 3 failles (1 critique, 2 moyennes) »."""
    profil = resultat.profil
    singulier, pluriel = profil.mot
    compte = resultat.compte()
    total = len(resultat.ouverts)
    if total == 0:
        return f"{'aucune' if profil.feminin else 'aucun'} {singulier} {profil.accorder('ouvert')[:-1]}"
    morceaux = [f"{n} {PLURIELS[g][n > 1]}" for g, n in compte.items() if n]
    return f"{total} {pluriel if total > 1 else singulier} ({', '.join(morceaux)})"


def _resume(resultat: Resultat) -> str:
    return (f"score {resultat.score}/100 · {compte_en_mots(resultat)} · {resultat.nb_fichiers} fichiers · "
            f"{resultat.tokens} token · {resultat.duree:.1f} s")


def ligne_courte(c: Constat) -> str:
    """``CRITIQUE C02 src/agent.py:42 message → correctif``."""
    suffixe = {Confiance.A_VERIFIER: " [à vérifier]", Confiance.CONFIRMEE: " [confirmée par l'IA]"}.get(c.confiance, "")
    return f"{c.gravite.etiquette} {c.regle} {c.chemin}:{c.ligne} {c.message} → {c.correctif}{suffixe}"


def lignes_de_fin(resultat: Resultat) -> list[str]:
    """Alertes ignorées et avertissements, à la fin du rapport court."""
    lignes = []
    if resultat.ignores:
        lignes.append(f"{len(resultat.ignores)} alerte(s) ignorée(s) avec raison : voir le rapport Markdown.")
    lignes += [f"! {a}" for a in resultat.avertissements]
    return lignes


def court(resultat: Resultat) -> str:
    """Une ligne par faille : ``CRITIQUE C02 src/agent.py:42 message → correctif``."""
    lignes = [f"{resultat.profil.titre} · {_resume(resultat)}"]
    lignes += [ligne_courte(c) for c in resultat.ouverts]
    lignes += lignes_de_fin(resultat)
    return "\n".join(lignes)


def markdown(resultat: Resultat) -> str:
    profil = resultat.profil
    par_id = profil.par_id
    singulier, pluriel = profil.mot
    titre_pluriel = pluriel.capitalize()
    compte = resultat.compte()
    lignes = [
        f"# Rapport {profil.titre}",
        "",
        f"Projet `{resultat.racine.name}` · {resultat.date} · {profil.titre} {profil.version}",
        "",
        f"**Score : {resultat.score}/100** (objectif {profil.objectif} avant toute mise en ligne) · {resultat.nb_fichiers} fichiers · "
        f"{len(resultat.regles_appliquees)} règles · {resultat.tokens} token · {resultat.duree:.1f} s",
        "",
        f"| Gravité | {titre_pluriel} {profil.accorder('ouvert')} | Points retirés |",
        "| --- | --- | --- |",
    ]
    for g in Gravite:
        lignes.append(f"| {g.libelle.capitalize()} | {compte[g]} | {compte[g] * g.points} |")
    lignes += ["", f"## {titre_pluriel} {profil.accorder('ouvert')}", ""]
    if not resultat.ouverts:
        lignes.append(compte_en_mots(resultat).capitalize() + ".")
    else:
        lignes += [f"| Gravité | Règle | Emplacement | {singulier.capitalize()} | Correctif proposé | Confiance |",
                   "| --- | --- | --- | --- | --- | --- |"]
        for c in resultat.ouverts:
            regle = par_id.get(c.regle)
            references = f" ({', '.join(regle.owasp)})" if regle and regle.owasp else ""
            message = c.message.replace("|", "\\|")
            correctif = c.correctif.replace("|", "\\|")
            lignes.append(
                f"| {c.gravite.libelle} | {c.regle}{references} | `{c.chemin}:{c.ligne}` | {message} | {correctif} | {c.confiance.value} |"
            )
    if resultat.ignores:
        lignes += ["", "## Alertes ignorées", "", "| Règle | Emplacement | Raison |", "| --- | --- | --- |"]
        for c in resultat.ignores:
            lignes.append(f"| {c.regle} | `{c.chemin}:{c.ligne}` | {c.raison_ignore} |")
    en_attente = [r for r in profil.catalogue if not r.active]
    if en_attente:
        phases = Counter(r.phase for r in en_attente)
        lignes += [
            "",
            "## Vérifications pas encore actives",
            "",
            "; ".join(f"phase {p} : {n} règles" for p, n in sorted(phases.items()))
            + f". Liste complète : `{profil.nom} regles --toutes`.",
        ]
    if resultat.avertissements:
        lignes += ["", "## Avertissements", ""] + [f"- {a}" for a in resultat.avertissements]
    return "\n".join(lignes) + "\n"


def en_json(resultat: Resultat) -> dict:
    """Export lu par le dashboard de Zaindari (même format pour tous les outils du moteur)."""
    profil = resultat.profil
    par_id = profil.par_id
    compte = resultat.compte()
    return {
        "outil": profil.nom,
        "version": profil.version,
        "projet": resultat.racine.name,
        "date": resultat.date,
        "score": resultat.score,
        "objectif": profil.objectif,
        "tokens": resultat.tokens,
        "duree_s": round(resultat.duree, 3),
        "fichiers": resultat.nb_fichiers,
        "compte": {g.libelle: compte[g] for g in Gravite},
        "bloquant_mise_en_ligne": any(c.gravite.rang >= Gravite.ELEVEE.rang for c in resultat.ouverts),
        "failles": [
            {
                "regle": c.regle,
                "titre": par_id[c.regle].titre if c.regle in par_id else "",
                "owasp": list(par_id[c.regle].owasp) if c.regle in par_id else [],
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


NIVEAUX_SARIF = {Gravite.CRITIQUE: ("error", "9.5"), Gravite.ELEVEE: ("error", "7.5"), Gravite.MOYENNE: ("warning", "5.0"), Gravite.FAIBLE: ("note", "2.0")}
SCHEMA_SARIF = "https://json.schemastore.org/sarif-2.1.0.json"


def sarif(resultat: Resultat) -> dict:
    """SARIF 2.1.0 pour l'onglet Security de GitHub (code scanning). Les alertes ignorées sont marquées « suppressions »."""
    profil = resultat.profil
    utilisees = sorted({c.regle for c in resultat.constats if c.confiance != Confiance.FAUX_POSITIF})
    regles = []
    for ident in utilisees:
        r = profil.par_id.get(ident)
        if r is None:
            continue
        niveau, score = NIVEAUX_SARIF[r.gravite]
        regles.append({
            "id": r.id,
            "name": r.id,
            "shortDescription": {"text": r.titre},
            "fullDescription": {"text": f"{r.titre}. Cherche : {r.motif}."},
            "help": {"text": f"Correctif proposé : {r.correctif}", "markdown": f"**Correctif proposé :** {r.correctif}"},
            "defaultConfiguration": {"level": niveau},
            "properties": {"tags": ["security", *r.owasp], "security-severity": score, "precision": "high" if r.methode == "R" else "medium"},
        })
    index = {r["id"]: i for i, r in enumerate(regles)}
    resultats = []
    for c in resultat.constats:
        if c.confiance == Confiance.FAUX_POSITIF or c.regle not in index:
            continue
        niveau, score = NIVEAUX_SARIF[c.gravite]
        suffixe = " (à vérifier)" if c.confiance == Confiance.A_VERIFIER else ""
        entree = {
            "ruleId": c.regle,
            "ruleIndex": index[c.regle],
            "level": niveau,
            "message": {"text": f"{c.message} → {c.correctif}{suffixe}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": c.chemin, "uriBaseId": "%SRCROOT%"},
                                                "region": {"startLine": max(1, c.ligne)}}}],
            "partialFingerprints": {f"{profil.nom}/v1": f"{c.regle}:{c.chemin}:{c.message[:80]}"},
            "properties": {"security-severity": score, "confiance": c.confiance.value},
        }
        if c.ignore:
            entree["suppressions"] = [{"kind": "inSource" if "jusqu'au" not in c.raison_ignore else "external", "justification": c.raison_ignore}]
        resultats.append(entree)
    return {
        "$schema": SCHEMA_SARIF,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": profil.titre, "version": profil.version, "informationUri": f"https://github.com/untxia/{profil.nom}",
                                "semanticVersion": profil.version, "rules": regles}},
            "automationDetails": {"id": f"{profil.nom}/"},
            "columnKind": "utf16CodeUnits",
            "results": resultats,
        }],
    }


def rendre(resultat: Resultat, format_: str) -> str:
    if format_ == "court":
        return court(resultat)
    if format_ == "markdown":
        return markdown(resultat)
    if format_ == "json":
        return json.dumps(en_json(resultat), ensure_ascii=False, indent=2)
    if format_ == "sarif":
        return json.dumps(sarif(resultat), ensure_ascii=False, indent=2)
    raise ValueError(f"format inconnu : {format_} (court, markdown, json ou sarif)")
