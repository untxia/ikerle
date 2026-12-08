"""``ikerle demo`` : crée un faux projet vulnérable, le scanne et vérifie la porte de la phase 1."""

from __future__ import annotations

import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import faux_secrets
from .modeles import Gravite
from .moteur import Reglages, Resultat, scanner
from .regles import regles_actives

DUREE_MAX = 10.0


def ecrire_exemples(dossier: Path, exemples: dict[str, str], valeurs: dict[str, str]) -> None:
    for relatif, contenu in exemples.items():
        chemin = dossier / relatif
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(faux_secrets.remplir(contenu, valeurs), encoding="utf-8")


@dataclass
class BilanDemo:
    dossier: Path
    vulnerable: Resultat
    sain: Resultat
    manquees: list[str]
    faux_positifs_critiques: list[str]
    duree: float

    @property
    def porte_franchie(self) -> bool:
        return not self.manquees and not self.faux_positifs_critiques and self.duree < DUREE_MAX


def construire(dossier: Path) -> None:
    """Un sous-dossier par règle : vulnerable/<ID>/ et sain/<ID>/, faux secrets générés à la volée."""
    valeurs = faux_secrets.generer()
    for regle in regles_actives():
        ecrire_exemples(dossier / "vulnerable" / regle.id, regle.exemple_vulnerable, valeurs)
        ecrire_exemples(dossier / "sain" / regle.id, regle.exemple_sain, valeurs)
    (dossier / "LISEZMOI.txt").write_text(
        "Faux projet créé par « ikerle demo ».\n"
        "vulnerable/<ID>/ contient la faille de la règle <ID>, sain/<ID>/ sa version corrigée.\n"
        "Tous les secrets sont faux et générés à la volée.\n",
        encoding="utf-8",
    )


def lancer(dossier: Path | None = None, garder: bool = False) -> BilanDemo:
    debut = time.perf_counter()
    temporaire = dossier is None
    dossier = Path(tempfile.mkdtemp(prefix="ikerle-demo-")) if dossier is None else dossier
    dossier.mkdir(parents=True, exist_ok=True)
    try:
        construire(dossier)
        reglages = Reglages()
        vulnerable = scanner(dossier / "vulnerable", reglages=reglages)
        sain = scanner(dossier / "sain", reglages=reglages)
        manquees = []
        for regle in regles_actives():
            if not any(c.regle == regle.id and c.chemin.startswith(f"{regle.id}/") for c in vulnerable.constats):
                manquees.append(regle.id)
        faux_positifs = [
            f"{c.regle} {c.chemin}:{c.ligne}" for c in sain.constats if c.gravite == Gravite.CRITIQUE
        ]
        return BilanDemo(dossier, vulnerable, sain, manquees, faux_positifs, time.perf_counter() - debut)
    finally:
        if temporaire and not garder:
            shutil.rmtree(dossier, ignore_errors=True)
