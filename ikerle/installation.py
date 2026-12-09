"""Plan d'installation dans un projet : ce qui serait créé, montré d'abord, écrit seulement sur validation.

Commun aux outils du moteur (``sendo init``, ``ikerle init``). Règles fixes :

- rien n'est écrit sans ``appliquer()`` (la commande ne l'appelle qu'avec ``--appliquer``) ;
- un fichier existant n'est jamais écrasé ; une section balisée est seulement ajoutée à la fin, une seule fois ;
- aucun chemin ne sort du dossier du projet ;
- fins de ligne Unix et UTF-8, sur Windows comme sur Linux.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

CREER = "créer"
COMPLETER = "compléter"


@dataclass
class Ajout:
    """Un fichier à créer, ou une section à ajouter à la fin d'un fichier (``mode=COMPLETER``, repérée par ``marque``)."""

    chemin: str
    contenu: str
    raison: str
    mode: str = CREER
    marque: str = ""
    entete: str = ""  # début du fichier s'il faut le créer pour y ajouter la section
    executable: bool = False  # hook git : rendu exécutable après création


@dataclass
class Plan:
    racine: Path
    ajouts: list[Ajout] = field(default_factory=list)
    remarques: list[str] = field(default_factory=list)  # ce que l'outil ne fait pas lui-même (commande à lancer)

    def _cible(self, ajout: Ajout) -> Path:
        racine = self.racine.resolve()
        cible = (racine / ajout.chemin).resolve()
        if not cible.is_relative_to(racine):
            raise ValueError(f"chemin hors du projet refusé : {ajout.chemin}")
        return cible

    def etat(self, ajout: Ajout) -> str:
        """« à créer », « section à ajouter », « existe déjà, laissé tel quel » ou « section déjà présente »."""
        cible = self._cible(ajout)
        if ajout.mode == COMPLETER:
            if not cible.is_file():
                return "à créer"
            texte = cible.read_text(encoding="utf-8", errors="replace")
            return "section déjà présente" if ajout.marque and ajout.marque in texte else "section à ajouter"
        return "existe déjà, laissé tel quel" if cible.exists() else "à créer"

    @property
    def a_faire(self) -> list[Ajout]:
        return [a for a in self.ajouts if self.etat(a) in ("à créer", "section à ajouter")]

    def lignes(self) -> list[str]:
        largeur = max((len(a.chemin) for a in self.ajouts), default=0)
        lignes = [f"  {'+' if a in self.a_faire else '='} {a.chemin:<{largeur}}  {self.etat(a)} : {a.raison}" for a in self.ajouts]
        return lignes + [f"  ~ {r}" for r in self.remarques]

    def appliquer(self) -> list[str]:
        """Écrit ce qui manque ; renvoie les chemins écrits. Ne touche jamais à un fichier existant, sauf l'ajout d'une section."""
        ecrits = []
        for ajout in self.a_faire:
            cible = self._cible(ajout)
            contenu = ajout.contenu if ajout.contenu.endswith("\n") else ajout.contenu + "\n"
            if ajout.mode == COMPLETER and cible.is_file():
                texte = cible.read_text(encoding="utf-8", errors="replace")
                contenu = ("" if texte.endswith("\n") else "\n") + "\n" + contenu
                with open(cible, "a", encoding="utf-8", newline="\n") as f:
                    f.write(contenu)
            else:
                cible.parent.mkdir(parents=True, exist_ok=True)
                if ajout.mode == COMPLETER and ajout.entete:
                    contenu = ajout.entete.rstrip("\n") + "\n\n" + contenu
                with open(cible, "x", encoding="utf-8", newline="\n") as f:  # « x » : échoue plutôt que d'écraser
                    f.write(contenu)
                if ajout.executable:
                    cible.chmod(cible.stat().st_mode | 0o111)  # sans effet sous Windows, où git lance les hooks avec sh
            ecrits.append(ajout.chemin)
        return ecrits
