"""Moteur : parcours des fichiers, application des règles, alertes ignorées, score.

Le moteur sert plusieurs outils : chaque outil passe son ``Profil`` (nom, catalogue, réglages).
Sans profil, c'est celui d'Ikerle.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import inspect
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from . import __version__
from .modeles import Confiance, Constat, Fichier, Gravite, Profil, Projet, Regle
from .regles import CATALOGUE

IKERLE = Profil(nom="ikerle", titre="Ikerle", version=__version__, motif_id=r"[A-K]\d{2}|V\d{3}", catalogue=tuple(CATALOGUE))

DOSSIERS_EXCLUS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", ".svelte-kit", ".nuxt",
    ".output", "coverage", ".ikerle", ".sendo", ".turbo", ".vercel", "target", "vendor", "site-packages", ".mypy_cache",
    ".pytest_cache", ".tox", ".idea", ".cache", ".parcel-cache", "out", ".expo", ".gradle", "Pods", ".terraform",
}
EXTENSIONS_TEXTE = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue", ".astro", ".json", ".jsonc", ".yaml", ".yml",
    ".toml", ".md", ".txt", ".html", ".htm", ".jinja", ".j2", ".njk", ".ini", ".cfg", ".conf", ".sql", ".prompt", ".sh",
    ".ps1", ".bat", ".env", ".properties", ".xml",
}
FICHIERS_EXCLUS = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "uv.lock", "bun.lockb",
    "composer.lock", "Gemfile.lock", ".ikerle.json", ".sendo.json",
}
TAILLE_MAX = 1_000_000
IGNORE_EN_LIGNE = IKERLE.ignore_en_ligne


# ---------------------------------------------------------------------------
# Réglages du projet (.ikerle.json, .sendo.json…)
# ---------------------------------------------------------------------------


@dataclass
class Reglages:
    exclure: list[str] = field(default_factory=list)
    ignorer: list[dict] = field(default_factory=list)
    echec_sur: Optional[str] = None
    budget_tokens: int = 20000
    erreurs: list[str] = field(default_factory=list)
    brut: dict = field(default_factory=dict)  # tout le fichier, pour les réglages propres à un outil
    fichier: str = ".ikerle.json"

    @classmethod
    def charger(cls, racine: Path, profil: Profil = IKERLE) -> "Reglages":
        nom = profil.fichier_reglages
        chemin = racine / nom
        if not chemin.is_file():
            return cls(fichier=nom)
        try:
            donnees = json.loads(chemin.read_text(encoding="utf-8"))
            if not isinstance(donnees, dict):
                raise ValueError("un objet JSON est attendu")
            return cls(
                exclure=list(donnees.get("exclure", [])),
                ignorer=list(donnees.get("ignorer", [])),
                echec_sur=donnees.get("echec_sur"),
                budget_tokens=int(donnees.get("budget_tokens", 20000)),
                brut=donnees,
                fichier=nom,
            )
        except (json.JSONDecodeError, OSError, ValueError, TypeError) as e:
            return cls(erreurs=[f"{nom} illisible : {e}"], fichier=nom)


# ---------------------------------------------------------------------------
# Collecte des fichiers
# ---------------------------------------------------------------------------


def _est_texte(chemin: Path) -> bool:
    nom = chemin.name
    if nom in FICHIERS_EXCLUS or nom.endswith((".min.js", ".min.css", ".map")):
        return False
    if nom.lower().startswith("dockerfile") or nom.startswith(".env") or nom in {".mcp.json", ".gitignore", "Makefile", "Procfile"}:
        return True
    return chemin.suffix.lower() in EXTENSIONS_TEXTE


def _exclu(relatif: str, motifs: list[str]) -> bool:
    for motif in motifs:
        m = motif.rstrip("/")
        if relatif == m or relatif.startswith(m + "/") or fnmatch.fnmatch(relatif, motif):
            return True
    return False


def collecter(racine: Path, reglages: Reglages, seulement: Optional[set[str]] = None, profil: Profil = IKERLE) -> Projet:
    fichiers: list[Fichier] = []
    tous: list[str] = []
    for dossier, sous_dossiers, noms in os.walk(racine):
        sous_dossiers[:] = sorted(d for d in sous_dossiers if d not in DOSSIERS_EXCLUS and d != profil.dossier)
        base = Path(dossier)
        for nom in sorted(noms):
            chemin = base / nom
            relatif = chemin.relative_to(racine).as_posix()
            if _exclu(relatif, reglages.exclure):
                continue
            tous.append(relatif)
            if not _est_texte(chemin):
                continue
            try:
                if chemin.stat().st_size > TAILLE_MAX:
                    continue
                texte = chemin.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "\x00" in texte[:2000]:
                continue
            fichiers.append(Fichier(racine=racine, chemin=relatif, texte=texte))
    zaindari = (racine / ".zaindari").exists() or (racine / "zaindari.json").exists()
    projet = Projet(racine=racine, fichiers=fichiers, tous_les_chemins=tous, zaindari_present=zaindari)
    projet.seulement = seulement  # type: ignore[attr-defined]
    return projet


def fichiers_modifies(racine: Path) -> set[str]:
    """Fichiers modifiés, indexés ou nouveaux d'après git (pour --changed).

    ``-z`` donne les chemins bruts en UTF-8 : sans lui, git échappe les noms accentués (« donn\\303\\251es.py »)
    et le fichier échapperait au hook.
    """
    resultat: set[str] = set()
    for args in (["diff", "--name-only", "-z", "HEAD"], ["diff", "--name-only", "-z", "--cached"],
                 ["ls-files", "-z", "--others", "--exclude-standard"]):
        try:
            r = subprocess.run(["git", *args], cwd=racine, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            resultat.update(s for s in r.stdout.split("\0") if s)
    return resultat


# ---------------------------------------------------------------------------
# Alertes ignorées
# ---------------------------------------------------------------------------


def _ignore_en_ligne(fichier: Optional[Fichier], constat: Constat, motif: "re.Pattern[str]" = IGNORE_EN_LIGNE) -> tuple[bool, str]:
    if fichier is None:
        return False, ""
    for num in (constat.ligne, constat.ligne - 1):
        if 1 <= num <= len(fichier.lignes):
            m = motif.search(fichier.lignes[num - 1])
            if m and constat.regle in re.split(r"\s*,\s*", m.group("ids")):
                raison = re.sub(r"(\*/|-->|#}|%})\s*$", "", m.group("raison")).strip(" :-—")
                if not raison:
                    return False, "ignore refusé : raison manquante"
                return True, raison
    return False, ""


def _ignore_reglages(reglages: Reglages, constat: Constat, aujourd_hui: dt.date) -> tuple[bool, str]:
    for entree in reglages.ignorer:
        if entree.get("regle") != constat.regle:
            continue
        motif = entree.get("fichier", "*")
        if not fnmatch.fnmatch(constat.chemin, motif):
            continue
        if "ligne" in entree and int(entree["ligne"]) != constat.ligne:
            continue
        raison = str(entree.get("raison", "")).strip()
        expire = str(entree.get("expire", "")).strip()
        if not raison or not expire:
            return False, f"ignore refusé : raison et date d'expiration obligatoires dans {reglages.fichier}"
        try:
            date = dt.date.fromisoformat(expire)
        except ValueError:
            return False, f"ignore refusé : date d'expiration invalide ({expire})"
        if date < aujourd_hui:
            return False, f"ignore expiré le {expire}"
        return True, f"{raison} (jusqu'au {expire})"
    return False, ""


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------


@dataclass
class Resultat:
    racine: Path
    constats: list[Constat]
    nb_fichiers: int
    regles_appliquees: list[str]
    duree: float
    date: str
    avertissements: list[str] = field(default_factory=list)
    tokens: int = 0
    profil: Profil = IKERLE

    @property
    def ouverts(self) -> list[Constat]:
        return [c for c in self.constats if not c.ignore and c.confiance != Confiance.FAUX_POSITIF]

    @property
    def ignores(self) -> list[Constat]:
        return [c for c in self.constats if c.ignore]

    @property
    def score(self) -> int:
        return max(0, 100 - sum(c.gravite.points for c in self.ouverts))

    def compte(self) -> dict[Gravite, int]:
        return {g: sum(1 for c in self.ouverts if c.gravite == g) for g in Gravite}

    def echoue(self, seuil: Optional[Gravite]) -> bool:
        return seuil is not None and any(c.gravite.rang >= seuil.rang for c in self.ouverts)


def _appeler(regle: Regle, fichier: Optional[Fichier], projet: Projet) -> Iterable[Constat]:
    assert regle.detecter is not None
    if regle.portee == "projet":
        return regle.detecter(projet)
    if len(inspect.signature(regle.detecter).parameters) >= 2:
        return regle.detecter(fichier, projet)
    return regle.detecter(fichier)


def scanner(
    racine: Path | str,
    regles: Optional[list[Regle]] = None,
    seulement_modifies: bool = False,
    reglages: Optional[Reglages] = None,
    aujourd_hui: Optional[dt.date] = None,
    profil: Profil = IKERLE,
) -> Resultat:
    debut = time.perf_counter()
    racine = Path(racine).resolve()
    reglages = reglages or Reglages.charger(racine, profil)
    regles = regles if regles is not None else profil.regles_actives()
    aujourd_hui = aujourd_hui or dt.date.today()
    seulement = fichiers_modifies(racine) if seulement_modifies else None
    projet = collecter(racine, reglages, seulement, profil)
    avertissements = list(reglages.erreurs)
    if seulement_modifies and not seulement:
        avertissements.append("aucun fichier modifié d'après git")

    bruts: list[Constat] = []
    cibles = [f for f in projet.fichiers if seulement is None or f.chemin in seulement]
    for regle in regles:
        if not regle.active:
            continue
        try:
            if regle.portee == "projet":
                trouves = list(_appeler(regle, None, projet))
                if seulement is not None:
                    trouves = [c for c in trouves if c.chemin in seulement]
                bruts.extend(trouves)
            else:
                for f in cibles:
                    bruts.extend(_appeler(regle, f, projet))
        except Exception as e:  # une règle défaillante ne doit pas arrêter le scan
            avertissements.append(f"règle {regle.id} interrompue : {type(e).__name__}: {e}")

    constats: list[Constat] = []
    vus: set[tuple] = set()
    for c in bruts:
        if c.cle() in vus:
            continue
        vus.add(c.cle())
        fichier = projet.fichier(c.chemin)
        ignore, raison = _ignore_en_ligne(fichier, c, profil.ignore_en_ligne)
        if not ignore and not raison:
            ignore, raison = _ignore_reglages(reglages, c, aujourd_hui)
        c.ignore = ignore
        c.raison_ignore = raison
        if not ignore and raison:
            c.message += f" ({raison})"
        constats.append(c)
    constats.sort(key=lambda c: (-c.gravite.rang, c.chemin, c.ligne, c.regle))

    return Resultat(
        racine=racine,
        constats=constats,
        nb_fichiers=len(cibles),
        regles_appliquees=[r.id for r in regles if r.active],
        duree=time.perf_counter() - debut,
        date=dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        avertissements=avertissements,
        profil=profil,
    )


# ---------------------------------------------------------------------------
# Dossier .ikerle/ (ou .<outil>/) : journal, historique et dernier rapport (jamais suivi par git)
# ---------------------------------------------------------------------------


def dossier_etat(racine: Path, profil: Profil = IKERLE) -> Path:
    dossier = racine / profil.dossier
    dossier.mkdir(exist_ok=True)
    gi = dossier / ".gitignore"
    if not gi.exists():
        gi.write_text(f"# Créé par {profil.titre} : ce dossier reste sur le poste, jamais dans git.\n*\n", encoding="utf-8")
    return dossier


def journaliser(racine: Path, action: str, profil: Profil = IKERLE) -> None:
    dossier = dossier_etat(racine, profil)
    horodatage = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    with open(dossier / "journal.log", "a", encoding="utf-8") as f:
        f.write(f"{horodatage} {profil.nom} {profil.version} {action}\n")


def enregistrer(resultat: Resultat, rapport_json: dict) -> None:
    profil = resultat.profil
    dossier = dossier_etat(resultat.racine, profil)
    (dossier / "dernier-rapport.json").write_text(json.dumps(rapport_json, ensure_ascii=False, indent=2), encoding="utf-8")
    compte = resultat.compte()
    ligne = {"date": resultat.date, "score": resultat.score, **{g.libelle: compte[g] for g in Gravite}, "tokens": resultat.tokens}
    with open(dossier / "historique.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    journaliser(
        resultat.racine,
        f"scan {resultat.nb_fichiers} fichiers, {len(resultat.ouverts)} {profil.mot[1]} {profil.accorder('ouvert')}, "
        f"{len(resultat.ignores)} {profil.accorder('ignoré')}, score {resultat.score}/100, {resultat.tokens} token",
        profil,
    )
