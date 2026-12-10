"""Règles issues de la veille : décrites en JSON, testées sur leurs exemples, puis activées.

Deux sortes de règles, toutes deux à 0 token pendant un scan :

- « dependance » : un paquet dans une plage de versions vulnérables (avis GitHub, OSV.dev) ;
- « motif » : une expression régulière sur certains fichiers, avec une condition facultative.

Elles vivent hors des projets, sur le poste : ``~/.ikerle/veille/`` (ou ``$IKERLE_DOSSIER/veille``).
``proposees/`` reçoit les règles neuves ; une règle passe dans ``actives/`` seulement si son exemple
vulnérable la déclenche et si son exemple sain reste muet (règle de conduite n° 9).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Iterator, Optional

from ..configs import dependances_directes, dependances_verrouillees
from ..modeles import Confiance, Constat, Fichier, Gravite, Projet, Regle

PREFIXE = "V"
MOTIF_ID = re.compile(r"^V\d{3}$")
OWASP_DEPENDANCE = ("LLM03", "ASI04")


def dossier_veille() -> Path:
    racine = Path(os.environ.get("IKERLE_DOSSIER") or Path.home() / ".ikerle")
    return racine / "veille"


def _sous_dossier(nom: str) -> Path:
    dossier = dossier_veille() / nom
    dossier.mkdir(parents=True, exist_ok=True)
    return dossier


# ---------------------------------------------------------------------------
# Versions et plages (« >= 0.0.5, < 0.1.16 »)
# ---------------------------------------------------------------------------


def version(texte: str) -> tuple[int, ...]:
    nombres = re.findall(r"\d+", texte.split("-")[0].split("+")[0])
    return tuple(int(n) for n in nombres[:4]) or (0,)


def _comparer(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    longueur = max(len(a), len(b))
    a, b = a + (0,) * (longueur - len(a)), b + (0,) * (longueur - len(b))
    return (a > b) - (a < b)


def dans_plage(v: str, plage: str) -> bool:
    """Toutes les bornes d'une plage GitHub (« >= 1.0, < 1.4.2 ») sont respectées."""
    if not v:
        return False
    for borne in [b.strip() for b in plage.split(",") if b.strip()]:
        m = re.match(r"(>=|<=|>|<|=)?\s*(\S+)", borne)
        if not m:
            return False
        operateur, cible = m.group(1) or "=", version(m.group(2))
        c = _comparer(version(v), cible)
        if not {"=": c == 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[operateur]:
            return False
    return True


def version_dans(plage: str) -> str:
    """Une version qui tombe dans la plage (pour l'exemple vulnérable), ou « » si aucune n'est trouvée."""
    candidats = []
    for borne in [b.strip() for b in plage.split(",")]:
        m = re.match(r"(>=|<=|>|<|=)?\s*(\S+)", borne)
        if not m:
            continue
        operateur, texte = m.group(1) or "=", m.group(2)
        if operateur in ("=", ">=", "<="):
            candidats.append("1.0.0" if operateur == ">=" and version(texte) == (0,) else texte)
        elif operateur == "<":
            parties = list(version(texte))
            for i in range(len(parties) - 1, -1, -1):
                if parties[i] > 0:
                    parties[i] -= 1
                    parties[i + 1:] = [99] * (len(parties) - i - 1)
                    candidats.append(".".join(map(str, parties)))
                    break
        elif operateur == ">":
            candidats.append(".".join(map(str, version(texte)[:-1] + (version(texte)[-1] + 1,))))
    return next((c for c in candidats if dans_plage(c, plage)), "")


# ---------------------------------------------------------------------------
# Règle JSON → Regle du moteur
# ---------------------------------------------------------------------------


def avis_de(d: dict) -> list[dict]:
    """Avis couverts par une règle de dépendance : la liste « avis », ou l'avis unique d'une règle plus ancienne."""
    if d.get("avis"):
        return list(d["avis"])
    return [{"ids": d.get("ids") or [d["source"].get("id", "")], "resume": d.get("resume") or d.get("titre", ""),
             "plages": d["plages"], "corrigee": d.get("corrigee", ""), "gravite": d.get("gravite", ""), "source": d["source"]}]


def version_conseillee(avis: list[dict], actuelle: str = "") -> str:
    """La plus petite version corrigée, plus récente que la version actuelle, qui n'est touchée par aucun avis du paquet.

    « » quand aucune ne l'est (par exemple un avis récent sans correctif touche toutes les versions suivantes).
    """
    candidates = sorted({a["corrigee"] for a in avis if a.get("corrigee") and (not actuelle or _comparer(version(a["corrigee"]), version(actuelle)) > 0)},
                        key=version)
    return next((c for c in candidates if not any(dans_plage(c, p) for a in avis for p in a["plages"])), "")


def _pluriel(nombre: int, mot: str) -> str:
    return f"{nombre} {mot}{'s' if nombre > 1 and not mot.endswith(('s', 'x')) else ''}"


def message_dependance(nom: str, v: str, touches: list[dict], avis: Optional[list[dict]] = None) -> str:
    """Un seul constat par dépendance, quel que soit le nombre d'avis qui la touchent."""
    cible = version_conseillee(avis or touches, v)
    corrigent = [a["corrigee"] for a in touches if a.get("corrigee")]
    if cible:
        conseil = f"passer en {cible} ou plus récente"
    elif len(corrigent) == len(touches):  # ces failles-là sont corrigées, mais d'autres, sans correctif, touchent les versions suivantes
        conseil = (f"passer au moins en {max(corrigent, key=version)} corrige "
                   f"{'cette faille' if len(touches) == 1 else 'ces failles'} ; aucune version sans faille connue à ce jour")
    else:
        conseil = "aucune version sans faille connue à ce jour"
    if len(touches) == 1:
        a = touches[0]
        return f"{nom} {v} : {a['resume']} ({a['source'].get('id', '')}) ; {conseil}"
    graves = sorted(touches, key=lambda a: gravite(a.get("gravite", "")).rang, reverse=True)
    par_gravite = ", ".join(_pluriel(n, g.libelle) for g, n in (
        (g, sum(1 for a in touches if gravite(a.get("gravite", "")) is g)) for g in Gravite) if n)
    ids = ", ".join(a["source"].get("id", "") for a in graves[:3]) + (" …" if len(graves) > 3 else "")
    return f"{nom} {v} : {len(touches)} failles connues ({par_gravite}), dont « {graves[0]['resume']} » ({ids}) ; {conseil}"


def _detecter_dependance(d: dict):
    ecosysteme, nom, avis = d["ecosysteme"], d["paquet"].lower(), avis_de(d)

    def detecter(projet: Projet) -> Iterator[Constat]:
        vues = set()
        for dep in dependances_verrouillees(projet) + [x for x in dependances_directes(projet) if x.version]:
            if dep.ecosysteme != ecosysteme or dep.nom.lower() != nom or (dep.chemin, dep.version) in vues:
                continue
            vues.add((dep.chemin, dep.version))
            touches = [a for a in avis if any(dans_plage(dep.version, p) for p in a["plages"])]
            if touches:
                pire = max((gravite(a.get("gravite", "")) for a in touches), key=lambda g: g.rang)
                yield regle.constat(dep.chemin, dep.ligne, message_dependance(nom, dep.version, touches, avis),
                                    confiance=Confiance.SURE, gravite=pire)

    regle = _regle(d, detecter, "projet")
    return regle


def _detecter_motif(d: dict):
    motif = re.compile(d["motif"], re.MULTILINE)
    condition = re.compile(d["condition"], re.MULTILINE) if d.get("condition") else None
    extensions = tuple(e.lower() for e in d.get("extensions") or ())

    def detecter(fichier: Fichier) -> Iterator[Constat]:
        if extensions and fichier.extension not in extensions:
            return
        if condition and not condition.search(fichier.texte):
            return
        for m in motif.finditer(fichier.texte):
            yield regle.constat(fichier, fichier.ligne_de(m.start()), d.get("message") or d["titre"])

    regle = _regle(d, detecter, "fichier")
    return regle


def gravite(texte: str) -> Gravite:
    try:
        return Gravite.depuis_texte(texte)
    except ValueError:
        return Gravite.MOYENNE


def _regle(d: dict, detecter, portee: str) -> Regle:
    return Regle(
        id=d["id"], titre=d["titre"], gravite=gravite(d.get("gravite", "")),
        owasp=tuple(d.get("owasp") or OWASP_DEPENDANCE), methode="V",
        motif=d.get("motif") or f"{d.get('ecosysteme')}/{d.get('paquet')} dans {' ou '.join(d.get('plages', []))}",
        conditions=f"veille : {d['source'].get('nom', '')} {d['source'].get('id', '')}".strip(),
        correctif=d["correctif"], exemple_vulnerable=d.get("exemple_vulnerable", {}), exemple_sain=d.get("exemple_sain", {}),
        detecter=detecter, portee=portee, phase=5,
    )


def construire(d: dict) -> Regle:
    """Regle du moteur à partir d'une règle de veille ; ValueError si la description est incomplète ou invalide."""
    for champ in ("id", "titre", "type", "correctif", "source"):
        if not d.get(champ):
            raise ValueError(f"champ « {champ} » manquant")
    if not MOTIF_ID.match(d["id"]):
        raise ValueError(f"identifiant invalide : {d['id']} (attendu : V001)")
    if d["type"] == "dependance":
        if not (d.get("ecosysteme") and d.get("paquet") and d.get("plages")):
            raise ValueError("règle de dépendance sans écosystème, paquet ou plage de versions")
        return _detecter_dependance(d)
    if d["type"] == "motif":
        try:
            re.compile(d.get("motif") or "")
            re.compile(d.get("condition") or "")
        except re.error as e:
            raise ValueError(f"expression régulière invalide : {e}") from e
        if not d.get("motif"):
            raise ValueError("règle de motif sans motif")
        return _detecter_motif(d)
    raise ValueError(f"type inconnu : {d['type']}")


# ---------------------------------------------------------------------------
# Exemples générés pour une règle de dépendance
# ---------------------------------------------------------------------------


def _fichier_dependance(ecosysteme: str, paquet: str, v: str) -> dict[str, str]:
    if ecosysteme == "npm":
        lock = {"name": "exemple", "lockfileVersion": 3, "packages": {"": {"name": "exemple", "dependencies": {paquet: v}},
                                                                      f"node_modules/{paquet}": {"version": v}}}
        return {"package-lock.json": json.dumps(lock, indent=2) + "\n"}
    return {"requirements.txt": f"{paquet}=={v}\n"}


def version_hors(plages: list[str], corrigee: str = "") -> str:
    """Une version hors de toutes les plages : la version corrigée si elle convient, sinon une version témoin."""
    for candidat in (corrigee, "0.0.1", "9999.0.0"):
        if candidat and not any(dans_plage(candidat, p) for p in plages):
            return candidat
    return ""


def exemples_dependance(d: dict) -> None:
    """Remplit exemple_vulnerable (version dans la plage) et exemple_sain (version corrigée, sinon hors plage)."""
    vulnerable = next((v for v in (version_dans(p) for p in d["plages"]) if v), "")
    if vulnerable and not d.get("exemple_vulnerable"):
        d["exemple_vulnerable"] = _fichier_dependance(d["ecosysteme"], d["paquet"], vulnerable)
    if not d.get("exemple_sain"):
        sain = version_hors(d["plages"], d.get("corrigee", ""))
        # toutes les versions sont touchées : l'exemple sain est un projet sans ce paquet
        d["exemple_sain"] = _fichier_dependance(d["ecosysteme"], d["paquet"] if sain else "autre-paquet", sain or "1.0.0")


def _avis(menace: dict) -> dict:
    return {"ids": menace["ids"], "resume": menace["resume"] or menace["source"]["id"], "plages": menace["plages"],
            "corrigee": menace.get("corrigee", ""), "gravite": menace["gravite"], "source": menace["source"]}


def completer(d: dict) -> dict:
    """Recalcule titre, gravité, plages, correctif et exemples d'une règle de dépendance à partir de ses avis."""
    avis, paquet = d["avis"], d["paquet"]
    pire = max((gravite(a.get("gravite", "")) for a in avis), key=lambda g: g.rang)
    corrigees = sorted({a["corrigee"] for a in avis if a.get("corrigee")}, key=version)
    # la version corrigée la plus récente, si aucun avis (même sans correctif) ne la touche
    cible = corrigees[-1] if corrigees and not any(dans_plage(corrigees[-1], p) for a in avis for p in a["plages"]) else ""
    sans = sum(1 for a in avis if not a.get("corrigee"))
    suivre = avis[0]["source"].get("url") or avis[0]["source"].get("id", "") if len(avis) == 1 else "ses avis GitHub"
    if cible:
        correctif = f"Passer {paquet} en version {cible} ou plus récente, puis relancer les tests."
    elif corrigees:
        correctif = (f"Passer {paquet} à la version conseillée dans le constat, puis relancer les tests ; "
                     f"{_pluriel(sans, 'avis')} sans correctif {'touchent' if sans > 1 else 'touche'} les versions les plus récentes : suivre {suivre}.")
    else:
        correctif = f"Pas encore de version corrigée : retirer {paquet} ou isoler son usage, et suivre {suivre}."
    if len(avis) == 1:
        a = avis[0]
        titre, source, resume = f"{paquet} : {a['resume']}", a["source"], a["resume"]
    else:
        titre = f"{paquet} : {len(avis)} failles connues, la plus grave {pire.libelle}"
        noms = sorted({a["source"].get("nom", "") for a in avis if a["source"].get("nom")})
        source = {"nom": " et ".join(noms), "id": f"{len(avis)} avis", "url": "", "date": max(a["source"].get("date", "") for a in avis)}
        resume = f"{len(avis)} avis sur {paquet}"
    d.update({"titre": titre[:140], "gravite": pire.libelle, "source": source, "resume": resume, "correctif": correctif,
              "ids": [i for a in avis for i in a["ids"]], "plages": [p for a in avis for p in a["plages"]], "corrigee": cible})
    d.pop("exemple_vulnerable", None)
    d.pop("exemple_sain", None)
    exemples_dependance(d)
    return d


def depuis_menaces(menaces: list[dict], id_: str) -> dict:
    """Une règle de dépendance pour un paquet, qui couvre tous ses avis (voir ``sources``)."""
    m = menaces[0]
    d = {"id": id_, "owasp": list(OWASP_DEPENDANCE), "type": "dependance", "ecosysteme": m["ecosysteme"], "paquet": m["paquet"],
         "avis": [_avis(x) for x in menaces], "etat": "proposee", "proposee_le": dt.date.today().isoformat()}
    return completer(d)


def depuis_menace(menace: dict, id_: str) -> dict:
    """Règle de dépendance proposée pour une menace normalisée (voir ``sources``)."""
    return depuis_menaces([menace], id_)


def ajouter_avis(d: dict, menaces: list[dict]) -> dict:
    """Ajoute des avis à une règle encore proposée (une règle active n'est jamais modifiée en silence)."""
    d["avis"] = avis_de(d) + [_avis(m) for m in menaces]
    d.pop("teste", None)
    return completer(d)


def paquet_de(d: dict) -> Optional[tuple[str, str]]:
    if d.get("type") == "dependance" and d.get("ecosysteme") and d.get("paquet"):
        return d["ecosysteme"], d["paquet"].lower()
    return None


# ---------------------------------------------------------------------------
# Test, stockage, activation
# ---------------------------------------------------------------------------


def tester(d: dict) -> tuple[bool, str]:
    """La règle déclenche sur son exemple vulnérable et reste muette sur son exemple sain."""
    from ..demo import ecrire_exemples
    from ..moteur import Reglages, scanner
    try:
        regle = construire(d)
    except ValueError as e:
        return False, f"règle invalide : {e}"
    if not d.get("exemple_vulnerable") or not d.get("exemple_sain"):
        return False, "exemple vulnérable ou sain manquant : la règle ne peut pas être testée"
    dossier = Path(tempfile.mkdtemp(prefix="ikerle-veille-"))
    try:
        resultats = {}
        for cas in ("exemple_vulnerable", "exemple_sain"):
            ecrire_exemples(dossier / cas, d[cas], {})
            resultats[cas] = scanner(dossier / cas, regles=[regle], reglages=Reglages())
        erreurs = [a for r in resultats.values() for a in r.avertissements if regle.id in a]
        if erreurs:
            return False, erreurs[0]
        declenche = any(c.regle == regle.id for c in resultats["exemple_vulnerable"].constats)
        muette = not any(c.regle == regle.id for c in resultats["exemple_sain"].constats)
        if declenche and muette:
            return True, "exemple vulnérable détecté, exemple sain muet"
        return False, ("exemple vulnérable non détecté" if not declenche else "") + \
            (" ; " if not declenche and not muette else "") + ("exemple sain signalé à tort" if not muette else "")
    finally:
        shutil.rmtree(dossier, ignore_errors=True)


def lire(etat: str) -> list[dict]:
    regles = []
    for chemin in sorted((dossier_veille() / etat).glob("V*.json")):
        try:
            regles.append(json.loads(chemin.read_text(encoding="utf-8")))  # ikerle: ignore[D03] règle de veille relue du disque, testée avant activation
        except (OSError, ValueError):
            continue
    return regles


def trouver(id_: str) -> tuple[Optional[dict], str]:
    for etat in ("proposees", "actives"):
        chemin = _sous_dossier(etat) / f"{id_.upper()}.json"
        if chemin.is_file():
            return json.loads(chemin.read_text(encoding="utf-8")), etat  # ikerle: ignore[D03] règle de veille relue du disque
    return None, ""


def ecrire(d: dict, etat: str) -> Path:
    chemin = _sous_dossier(etat) / f"{d['id']}.json"
    chemin.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return chemin


def prochain_id() -> str:
    pris = [int(p.stem[1:]) for etat in ("proposees", "actives", "retirees") for p in _sous_dossier(etat).glob("V*.json")
            if p.stem[1:].isdigit()]
    return f"{PREFIXE}{max(pris, default=0) + 1:03d}"


def journaliser(action: str) -> None:
    with open(dossier_veille() / "journal.log", "a", encoding="utf-8") as f:
        f.write(f"{dt.datetime.now().astimezone().isoformat(timespec='seconds')} {action}\n")


def effacer(d: dict, etat: str) -> None:
    (_sous_dossier(etat) / f"{d['id']}.json").unlink(missing_ok=True)


def regrouper_proposees() -> tuple[int, int]:
    """Fusionne les règles de dépendance proposées d'un même paquet en une seule (celle au plus petit numéro).

    Ne touche qu'aux règles proposées : les règles actives restent telles que l'utilisateur les a validées.
    Renvoie (règles avant, règles après) pour les paquets regroupés.
    """
    groupes: dict[tuple[str, str], list[dict]] = {}
    for d in lire("proposees"):
        cle_paquet = paquet_de(d)
        if cle_paquet:
            groupes.setdefault(cle_paquet, []).append(d)
    avant = apres = 0
    for regles_paquet in groupes.values():
        if len(regles_paquet) < 2:
            continue
        regles_paquet.sort(key=lambda r: r["id"])
        garde = regles_paquet[0]
        garde["avis"] = [a for r in regles_paquet for a in avis_de(r)]
        garde.pop("teste", None)
        completer(garde)
        ok, detail = tester(garde)
        garde["teste"] = {"date": dt.date.today().isoformat(), "reussi": ok, "detail": detail}
        ecrire(garde, "proposees")
        for r in regles_paquet[1:]:
            effacer(r, "proposees")
        journaliser(f"regroupées {', '.join(r['id'] for r in regles_paquet)} dans {garde['id']} ({garde['paquet']})")
        avant, apres = avant + len(regles_paquet), apres + 1
    return avant, apres


def activer(id_: str) -> tuple[bool, str]:
    d, etat = trouver(id_)
    if d is None:
        return False, f"{id_} introuvable dans {dossier_veille()}"
    ok, detail = tester(d)
    d["teste"] = {"date": dt.date.today().isoformat(), "reussi": ok, "detail": detail}
    if not ok:
        ecrire(d, etat)
        return False, f"{d['id']} reste proposée : {detail}"
    d["etat"] = "active"
    ecrire(d, "actives")
    if etat == "proposees":
        (_sous_dossier("proposees") / f"{d['id']}.json").unlink(missing_ok=True)
    journaliser(f"activée {d['id']} ({detail}) : {d['titre']}")
    return True, f"{d['id']} active : {detail}"


def retirer(id_: str) -> tuple[bool, str]:
    d, etat = trouver(id_)
    if d is None:
        return False, f"{id_} introuvable"
    d["etat"] = "retiree"
    ecrire(d, "retirees")
    (_sous_dossier(etat) / f"{d['id']}.json").unlink(missing_ok=True)
    journaliser(f"retirée {d['id']}")
    return True, f"{d['id']} retirée"


def actives() -> list[Regle]:
    """Règles de veille actives, prêtes pour le scan (une règle devenue invalide est ignorée)."""
    regles = []
    for d in lire("actives"):
        try:
            regles.append(construire(d))
        except (ValueError, KeyError):
            continue
    return regles
