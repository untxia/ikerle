"""Triage IA économe des cas « à vérifier » : ``ikerle scan --ia ollama --budget 20000``.

Seuls les constats ouverts marqués « à vérifier » sont envoyés, jamais le dépôt : un extrait de 10 lignes
autour de la ligne signalée, secrets masqués, 8 cas par requête. Ollama d'abord, Haiku en secours.
Un extrait déjà jugé vient du cache (0 token) ; au-delà du plafond, les cas restants ne sont pas jugés.
"""

from __future__ import annotations

from typing import Optional

from .modeles import Confiance, Constat
from .moteur import Resultat
from .triage_ia import TriageIA

AVANT, APRES = 4, 5  # 4 lignes avant, la ligne signalée, 5 après : 10 lignes


def extrait(resultat: Resultat, c: Constat) -> str:
    """Les 10 lignes autour du constat, numérotées ; vide si le fichier est illisible ou sans ligne précise."""
    if c.ligne < 1:
        return ""
    try:
        lignes = (resultat.racine / c.chemin).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""
    debut, fin = max(0, c.ligne - 1 - AVANT), min(len(lignes), c.ligne + APRES)
    return "\n".join(f"{n + 1:>5} {lignes[n]}" for n in range(debut, fin))


def question(resultat: Resultat, c: Constat) -> str:
    regle = next((r for r in resultat.profil.catalogue if r.id == c.regle), None)
    titre = f" ({regle.titre})" if regle else ""
    return (f"Règle {c.regle}{titre}, gravité {c.gravite.libelle}, dans {c.chemin} ligne {c.ligne} : {c.message}\n"
            f"Correctif prévu : {c.correctif}")


def trier(resultat: Resultat, ia: str, budget: int, triage: Optional[TriageIA] = None,
          enregistrer: bool = True, **options) -> TriageIA:
    """Juge les cas douteux ; met à jour la confiance des constats, les tokens et les avertissements du résultat."""
    triage = triage or TriageIA(resultat.racine, resultat.profil, ia=ia, budget=budget, **options)
    revus = []
    if triage.disponible:
        douteux = [c for c in resultat.ouverts if c.confiance == Confiance.A_VERIFIER]
        cas = [(c, extrait(resultat, c)) for c in douteux]
        cas = [(c, e) for c, e in cas if e]
        verdicts = triage.juger_lot([(question(resultat, c), e) for c, e in cas])
        for (c, _), v in zip(cas, verdicts):
            if v is None:
                continue
            if v.verdict == "confirme":
                c.confiance = Confiance.CONFIRMEE
                if v.correctif:
                    c.correctif = v.correctif
                revus.append(f"{c.regle} {c.chemin}:{c.ligne} confirmée par l'IA : {v.raison}")
            elif v.verdict == "faux_positif":
                c.confiance = Confiance.FAUX_POSITIF
                c.message = f"{c.message} — faux positif selon l'IA : {v.raison}"
                revus.append(f"{c.regle} {c.chemin}:{c.ligne} écartée par l'IA : {v.raison}")
        if enregistrer:
            triage.enregistrer()
    resultat.tokens += triage.jetons
    resultat.avertissements.append(triage.message)
    resultat.avertissements.extend(revus)
    return triage
