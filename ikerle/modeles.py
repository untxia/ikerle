"""Types de base partagés par le moteur, les règles et les rapports."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Optional


class Gravite(Enum):
    CRITIQUE = ("critique", 25, 4)
    ELEVEE = ("élevée", 10, 3)
    MOYENNE = ("moyenne", 4, 2)
    FAIBLE = ("faible", 1, 1)

    def __init__(self, libelle: str, points: int, rang: int) -> None:
        self.libelle = libelle
        self.points = points
        self.rang = rang

    @property
    def etiquette(self) -> str:
        """Libellé en capitales sans accent, pour le rapport court."""
        return {"critique": "CRITIQUE", "élevée": "ELEVEE", "moyenne": "MOYENNE", "faible": "FAIBLE"}[self.libelle]

    @classmethod
    def depuis_texte(cls, texte: str) -> "Gravite":
        t = texte.strip().lower().replace("é", "e")
        for g in cls:
            if g.libelle.replace("é", "e") == t:
                return g
        raise ValueError(f"gravité inconnue : {texte}")


class Confiance(Enum):
    SURE = "sûre"
    A_VERIFIER = "à vérifier"
    CONFIRMEE = "confirmée"
    FAUX_POSITIF = "faux positif"


@dataclass
class Constat:
    """Une faille trouvée par une règle."""

    regle: str
    gravite: Gravite
    chemin: str
    ligne: int
    message: str
    correctif: str
    confiance: Confiance = Confiance.SURE
    extrait: str = ""
    ignore: bool = False
    raison_ignore: str = ""

    def cle(self) -> tuple:
        return (self.regle, self.chemin, self.ligne)


@dataclass
class Fichier:
    """Un fichier du projet, avec des analyses calculées à la demande."""

    racine: Path
    chemin: str  # relatif à la racine, séparateur « / »
    texte: str
    _lignes: Optional[list[str]] = field(default=None, repr=False)
    _ast: object = field(default=None, repr=False)
    _ast_essaye: bool = field(default=False, repr=False)
    _llm: Optional[bool] = field(default=None, repr=False)

    @property
    def lignes(self) -> list[str]:
        if self._lignes is None:
            self._lignes = self.texte.splitlines()
        return self._lignes

    @property
    def nom(self) -> str:
        return self.chemin.rsplit("/", 1)[-1]

    @property
    def extension(self) -> str:
        nom = self.nom
        return nom[nom.rfind("."):].lower() if "." in nom else ""

    @property
    def est_python(self) -> bool:
        return self.extension == ".py"

    @property
    def est_js(self) -> bool:
        return self.extension in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue", ".astro"}

    @property
    def est_code(self) -> bool:
        return self.est_python or self.est_js

    @property
    def ast(self) -> Optional[ast.AST]:
        if not self.est_python:
            return None
        if not self._ast_essaye:
            self._ast_essaye = True
            try:
                self._ast = ast.parse(self.texte)
            except (SyntaxError, ValueError):
                self._ast = None
        return self._ast  # type: ignore[return-value]

    def ligne_de(self, position: int) -> int:
        """Numéro de ligne (1-based) d'une position dans le texte."""
        return self.texte.count("\n", 0, position) + 1


@dataclass
class Projet:
    racine: Path
    fichiers: list[Fichier]
    tous_les_chemins: list[str]  # y compris les fichiers non lus (binaires, .env…)
    zaindari_present: bool = False

    def fichier(self, chemin: str) -> Optional[Fichier]:
        for f in self.fichiers:
            if f.chemin == chemin:
                return f
        return None


Detecteur = Callable[..., Iterable[Constat]]


@dataclass
class Regle:
    """Une vérification du catalogue, avec les champs exigés par le cahier des charges."""

    id: str
    titre: str
    gravite: Gravite
    owasp: tuple[str, ...]
    methode: str  # R, R+IA, T ou V
    motif: str  # ce que la règle cherche
    conditions: str  # quand elle s'applique
    correctif: str  # correctif proposé (court, pour le rapport)
    exemple_vulnerable: dict[str, str] = field(default_factory=dict)
    exemple_sain: dict[str, str] = field(default_factory=dict)
    detecter: Optional[Detecteur] = None
    portee: str = "fichier"  # « fichier » ou « projet »
    phase: int = 1

    @property
    def famille(self) -> str:
        return self.id[0]

    @property
    def active(self) -> bool:
        return self.detecter is not None

    def constat(
        self,
        fichier: Fichier | str,
        ligne: int,
        message: str,
        confiance: Optional[Confiance] = None,
        extrait: str = "",
        gravite: Optional[Gravite] = None,
    ) -> Constat:
        chemin = fichier.chemin if isinstance(fichier, Fichier) else fichier
        if confiance is None:
            confiance = Confiance.SURE if self.methode == "R" else Confiance.A_VERIFIER
        return Constat(
            regle=self.id,
            gravite=gravite or self.gravite,
            chemin=chemin,
            ligne=ligne,
            message=message,
            correctif=self.correctif,
            confiance=confiance,
            extrait=extrait,
        )
