"""Failles connues des dépendances, d'après OSV.dev (base ouverte, sans clé ni compte).

Seul ``ikerle deps`` interroge le réseau. Le résultat est gardé dans ``.ikerle/cache-osv.json`` ;
``ikerle scan`` ne lit que ce cache (règle E07) : il reste hors ligne et rapide.
On n'envoie à OSV.dev que des noms de paquets publics et leurs versions, jamais de code.
"""

from __future__ import annotations

import datetime as dt
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from .configs import Dependance

URL_LOT = "https://api.osv.dev/v1/querybatch"
URL_FAILLE = "https://api.osv.dev/v1/vulns/"
FICHIER_CACHE = "cache-osv.json"
TAILLE_LOT = 500
DETAILS_MAX = 300  # au-delà, les failles sont listées sans leur gravité exacte

# Un transport reçoit (url, corps JSON ou None) et rend la réponse JSON : remplaçable dans les tests.
Transport = Callable[[str, Optional[dict]], dict]


def transport_http(url: str, corps: Optional[dict]) -> dict:
    donnees = json.dumps(corps).encode() if corps is not None else None
    requete = urllib.request.Request(url, data=donnees, method="POST" if corps is not None else "GET",
                                     headers={"Content-Type": "application/json", "User-Agent": "ikerle"})
    with urllib.request.urlopen(requete, timeout=30) as reponse:
        return json.loads(reponse.read().decode("utf-8"))


GRAVITES_GHSA = {"CRITICAL": "critique", "HIGH": "élevée", "MODERATE": "moyenne", "MEDIUM": "moyenne", "LOW": "faible"}


def _resume(faille: dict, ecosysteme: str, nom: str) -> dict:
    gravite = GRAVITES_GHSA.get(str((faille.get("database_specific") or {}).get("severity", "")).upper(), "")
    corrige = ""
    for affecte in faille.get("affected", []) or []:
        paquet = affecte.get("package") or {}
        if paquet.get("name", "").lower() != nom.lower() or paquet.get("ecosystem") != ecosysteme:
            continue
        for plage in affecte.get("ranges", []) or []:
            for evenement in plage.get("events", []) or []:
                if evenement.get("fixed"):
                    corrige = evenement["fixed"]
    alias = [a for a in faille.get("aliases", []) or [] if a.startswith("CVE-")]
    return {
        "id": faille.get("id", ""),
        "cve": alias[0] if alias else "",
        "resume": (faille.get("summary") or "")[:160],
        "gravite": gravite,
        "corrige": corrige,
    }


def interroger(deps: list[Dependance], transport: Transport = transport_http) -> dict[str, list[dict]]:
    """Failles connues par dépendance (clé ``ecosysteme/nom@version``). Lève ``OSError`` si OSV.dev est injoignable."""
    deps = [d for d in deps if d.version]
    trouvees: dict[str, list[str]] = {}
    for debut in range(0, len(deps), TAILLE_LOT):
        lot = deps[debut: debut + TAILLE_LOT]
        corps = {"queries": [{"package": {"name": d.nom, "ecosystem": d.ecosysteme}, "version": d.version} for d in lot]}
        try:
            reponse = transport(URL_LOT, corps)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            raise OSError(f"OSV.dev injoignable : {e}") from e
        for d, r in zip(lot, reponse.get("results", [])):
            ids = [v.get("id", "") for v in (r or {}).get("vulns", []) or [] if v.get("id")]
            trouvees[d.cle] = ids
    details: dict[str, dict] = {}
    a_detailler = sorted({i for ids in trouvees.values() for i in ids})[:DETAILS_MAX]
    for ident in a_detailler:
        try:
            details[ident] = transport(URL_FAILLE + ident, None)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            details[ident] = {"id": ident}
    resultat = {}
    for d in deps:
        resultat[d.cle] = [_resume(details.get(i, {"id": i}), d.ecosysteme, d.nom) for i in trouvees.get(d.cle, [])]
    return resultat


def chemin_cache(racine: Path, dossier: str = ".ikerle") -> Path:
    return racine / dossier / FICHIER_CACHE


def lire_cache(racine: Path, dossier: str = ".ikerle") -> dict:
    try:
        donnees = json.loads(chemin_cache(racine, dossier).read_text(encoding="utf-8"))
        return donnees if isinstance(donnees, dict) and isinstance(donnees.get("paquets"), dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def ecrire_cache(racine: Path, paquets: dict[str, list[dict]], dossier_etat: Path) -> None:
    donnees = {"date": dt.datetime.now().astimezone().isoformat(timespec="seconds"), "source": "OSV.dev", "paquets": paquets}
    (dossier_etat / FICHIER_CACHE).write_text(json.dumps(donnees, ensure_ascii=False, indent=1), encoding="utf-8")
