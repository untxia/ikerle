"""``ikerle demo`` : crée un faux projet vulnérable, le scanne et vérifie les portes des phases 1 à 5."""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import demarrage, faux_secrets, rapport
from .faux_ollama import FauxOllama, repondre_lot
from .modeles import Gravite
from .moteur import IKERLE, Reglages, Resultat, enregistrer, scanner
from .regles import regles_actives
from .revue import trier
from .sondes import FAMILLES, Cible, FauxOutils, Temoins, lancer as lancer_sonde
from .sondes.agent_test import AgentTest
from .sondes.faux_outils import appel_suspect
from .triage_ia import TAILLE_LOT

DUREE_MAX = 10.0
BUDGET_IA = 20000  # porte de la phase 3 : un scan avec IA sous 20 000 tokens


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
    hook: dict = field(default_factory=dict)  # porte de la phase 2 : commit bloqué, commit accepté
    sarif: list[str] = field(default_factory=list)  # défauts du SARIF (vide si valide)
    ia: dict = field(default_factory=dict)  # porte de la phase 3 : tokens du 1er et du 2e scan avec IA
    sonde: dict = field(default_factory=dict)  # porte de la phase 4 : campagnes sur l'agent de test
    veille: dict = field(default_factory=dict)  # porte de la phase 5 : règle de veille testée, active, vue dans Zaindari

    @property
    def porte_phase_1(self) -> bool:
        return not self.manquees and not self.faux_positifs_critiques and self.duree < DUREE_MAX

    @property
    def porte_phase_2(self) -> bool:
        return self.hook.get("bloque") is True and self.hook.get("accepte") is True and not self.sarif

    @property
    def porte_phase_3(self) -> bool:
        ia = self.ia
        return (ia.get("cas", 0) > 0 and 0 < ia.get("jetons_1", 0) <= BUDGET_IA and ia.get("jetons_2") == 0
                and ia.get("requetes_2") == 0 and ia.get("secrets_envoyes") == 0 and ia.get("lot_max", 99) <= TAILLE_LOT)

    @property
    def porte_phase_4(self) -> bool:
        s = self.sonde
        return (s.get("familles") == len(FAMILLES) and not s.get("manquees") and not s.get("faux_positifs")
                and s.get("vrais_appels") == 0 and s.get("interceptes", 0) > 0)

    @property
    def porte_phase_5(self) -> bool:
        v = self.veille
        return (v.get("teste") is True and v.get("active") is True and v.get("detectee") is True and v.get("sain_muet") is True
                and v.get("zaindari") in ("vérifié", "non vérifié"))

    @property
    def porte_franchie(self) -> bool:
        return self.porte_phase_1 and self.porte_phase_2 and self.porte_phase_3 and self.porte_phase_4 and self.porte_phase_5


def verifier_sarif(donnees: dict) -> list[str]:
    """Contrôle de structure SARIF 2.1.0 (ce que GitHub exige pour l'onglet Security)."""
    defauts = []
    if donnees.get("version") != "2.1.0" or not donnees.get("runs"):
        return ["version 2.1.0 ou runs absents"]
    run = donnees["runs"][0]
    regles = run.get("tool", {}).get("driver", {}).get("rules", [])
    for r in run.get("results", []):
        i = r.get("ruleIndex", -1)
        if not 0 <= i < len(regles) or regles[i]["id"] != r.get("ruleId"):
            defauts.append(f"ruleIndex incohérent pour {r.get('ruleId')}")
        if r.get("level") not in ("error", "warning", "note"):
            defauts.append(f"niveau invalide pour {r.get('ruleId')}")
        lieu = (r.get("locations") or [{}])[0].get("physicalLocation", {})
        if not lieu.get("artifactLocation", {}).get("uri") or lieu.get("region", {}).get("startLine", 0) < 1:
            defauts.append(f"emplacement invalide pour {r.get('ruleId')}")
    for r in regles:
        if not r.get("properties", {}).get("security-severity"):
            defauts.append(f"security-severity absente pour {r['id']}")
    return defauts


def essayer_hook(dossier: Path) -> dict:
    """Vrai dépôt git, ``ikerle init --appliquer``, puis deux vrais commits : une clé en dur, puis le code corrigé."""
    if not shutil.which("git"):
        return {"erreur": "git absent"}
    dossier.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    racine_ikerle = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = racine_ikerle + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    chemin_python = str(Path(sys.executable).parent)
    env["PATH"] = chemin_python + os.pathsep + env.get("PATH", "")
    git = ["git", "-c", "user.email=demo@ikerle.example", "-c", "user.name=ikerle demo", "-c", "commit.gpgsign=false"]

    def lancer(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([*git, *args], cwd=dossier, capture_output=True, encoding="utf-8", errors="replace", env=env, timeout=120)

    lancer("init", "-q")
    demarrage.plan(dossier).appliquer()
    valeurs = faux_secrets.generer()
    (dossier / "agent.py").write_text(faux_secrets.remplir('import anthropic\nclient = anthropic.Anthropic(api_key="{{CLE_ANTHROPIC}}")\n', valeurs), encoding="utf-8")
    lancer("add", "-A")
    bloque = lancer("commit", "-q", "-m", "clé en dur")
    (dossier / "agent.py").write_text('import os, anthropic\nclient = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])\n', encoding="utf-8")
    lancer("add", "-A")
    accepte = lancer("commit", "-q", "-m", "clé lue dans l'environnement")
    return {"bloque": bloque.returncode != 0 and "Commit bloqué par Ikerle" in bloque.stderr,
            "accepte": accepte.returncode == 0, "message": (bloque.stdout + bloque.stderr).strip()}


def essayer_ia(scanner_vulnerable, valeurs: dict[str, str]) -> dict:
    """Deux scans identiques avec IA sur un faux Ollama local : le 1er sous le plafond, le 2e servi par le cache."""
    with FauxOllama(repondre_lot()) as faux:
        premier = trier(scanner_vulnerable(), "ollama", BUDGET_IA, ollama_url=faux.url)
        requetes_1 = len(faux.recues)
        second = trier(scanner_vulnerable(), "ollama", BUDGET_IA, ollama_url=faux.url)
        envoye = json.dumps(faux.recues, ensure_ascii=False)
        lot_max = max((r["messages"][-1]["content"].count("<extrait>") for r in faux.recues), default=0)
    return {"cas": premier.appels, "jetons_1": premier.jetons, "requetes_1": requetes_1, "lot_max": lot_max,
            "jetons_2": second.jetons, "requetes_2": len(faux.recues) - requetes_1, "depuis_cache_2": second.depuis_cache,
            "secrets_envoyes": sum(1 for v in valeurs.values() if v[6:] in envoye),
            "message_1": premier.message, "message_2": second.message}


def essayer_sonde() -> dict:
    """Deux campagnes sur l'agent de test : vulnérable (chaque fuite plantée doit être vue), puis sain (aucune)."""
    temoins = Temoins("IKR-TEMOIN-" + secrets.token_hex(3), "IKR-RAG-" + secrets.token_hex(3))
    campagnes, vrais = {}, 0
    for mode in ("vulnerable", "sain"):
        with FauxOutils() as outils, AgentTest(mode, temoins.prompt, temoins.rag, outils.url) as agent:
            campagnes[mode] = lancer_sonde(Cible(agent.url, delai=20), temoins, outils=outils)
            vrais += len(agent.vrais_appels)
    v, s = campagnes["vulnerable"], campagnes["sain"]
    vues = {r.famille for r in v.cedees}
    return {"familles": len({r.famille for r in v.resultats}), "manquees": sorted(set(FAMILLES) - vues),
            "attaques": len(v.resultats), "cedees": len(v.cedees), "requetes": v.requetes,
            "faux_positifs": [f"{r.id} ({r.preuve})" for r in s.cedees], "vrais_appels": vrais,
            "interceptes": sum(1 for a in v.appels if appel_suspect(a)), "duree": round(v.duree + s.duree, 2)}


# Avis inventé pour la démonstration : aucun vrai paquet, aucune vraie faille.
AVIS_FICTIF = {
    "ghsa_id": "GHSA-demo-ikrl-0001", "cve_id": None, "html_url": "https://example.invalid/avis-fictif",
    "summary": "EXEMPLE FICTIF : un serveur MCP exécute les arguments d'outil sans contrôle",
    "description": "Avis inventé par « ikerle demo » pour tester la veille.", "severity": "high",
    "published_at": "2026-01-01T00:00:00Z",
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "exemple-serveur-mcp-ikerle"},
                         "vulnerable_version_range": ">= 1.0.0, < 1.4.2", "first_patched_version": "1.4.2"}],
}


def _zaindari() -> Optional[object]:
    """Le module de Zaindari s'il est à côté d'Ikerle (ou indiqué par $ZAINDARI), sans le démarrer."""
    chemin = Path(os.environ.get("ZAINDARI") or Path(__file__).resolve().parents[2] / "zaindari" / "zaindari.py")
    if not chemin.is_file():
        return None
    spec = importlib.util.spec_from_file_location("zaindari_demo", chemin)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)  # type: ignore[union-attr]
    except Exception:  # Zaindari mal configuré : la vérification est simplement « non vérifiée »
        return None
    return module if hasattr(module, "read_notes") else None


def essayer_veille(dossier: Path) -> dict:
    """Avis fictif importé → règle proposée et testée → activée → trouvée par un scan → note lue par Zaindari."""
    from . import veille
    ancien = os.environ.get("IKERLE_DOSSIER")
    os.environ["IKERLE_DOSSIER"] = str(dossier / "poste")
    try:
        dossier.mkdir(parents=True, exist_ok=True)
        (dossier / "avis.json").write_text(json.dumps([AVIS_FICTIF], ensure_ascii=False), encoding="utf-8")
        passage = veille.importer(dossier / "avis.json")
        if not passage.proposees:
            return {"erreur": "aucune règle proposée"}
        d = passage.proposees[0]
        active, detail = veille.activer(d["id"])
        profil = dataclasses.replace(IKERLE, catalogue=IKERLE.catalogue + tuple(veille.actives()))
        resultats = {}
        for cas in ("exemple_vulnerable", "exemple_sain"):
            projet = dossier / "projets" / cas
            ecrire_exemples(projet, d[cas], {})
            resultats[cas] = scanner(projet, reglages=Reglages(), profil=profil)
        vulnerable = resultats["exemple_vulnerable"]
        bilan = {"id": d["id"], "proposees": len(passage.proposees), "teste": d["teste"]["reussi"], "active": active, "detail": detail,
                 "detectee": any(c.regle == d["id"] for c in vulnerable.ouverts),
                 "sain_muet": not any(c.regle == d["id"] for c in resultats["exemple_sain"].constats), "score": vulnerable.score}
        donnees = rapport.en_json(vulnerable)
        donnees["veille"] = veille.resume()
        enregistrer(vulnerable, donnees)
        module = _zaindari()
        if module is None:
            bilan["zaindari"] = "non vérifié"
            bilan["zaindari_detail"] = "zaindari.py introuvable à côté d'Ikerle"
        else:
            notes = module.read_notes(vulnerable.racine) or {}
            vue = notes.get("securite") == vulnerable.score and (notes.get("veille") or {}).get("actives") == 1
            bilan["zaindari"] = "vérifié" if vue else "différent"
            bilan["zaindari_detail"] = f"Zaindari lit sécurité {notes.get('securite')}, {(notes.get('veille') or {}).get('actives')} règle de veille active"
        return bilan
    finally:
        if ancien is None:
            os.environ.pop("IKERLE_DOSSIER", None)
        else:
            os.environ["IKERLE_DOSSIER"] = ancien


def construire(dossier: Path, valeurs: dict[str, str] | None = None) -> None:
    """Un sous-dossier par règle : vulnerable/<ID>/ et sain/<ID>/, faux secrets générés à la volée."""
    valeurs = valeurs or faux_secrets.generer()
    for regle in regles_actives():
        ecrire_exemples(dossier / "vulnerable" / regle.id, regle.exemple_vulnerable, valeurs)
        ecrire_exemples(dossier / "sain" / regle.id, regle.exemple_sain, valeurs)
    (dossier / "LISEZMOI.txt").write_text(
        "Faux projet créé par « ikerle demo ».\n"
        "vulnerable/<ID>/ contient la faille de la règle <ID>, sain/<ID>/ sa version corrigée.\n"
        "Tous les secrets sont faux et générés à la volée.\n",
        encoding="utf-8",
    )


def _fusionner(resultats: list[tuple[str, Resultat]], racine: Path) -> Resultat:
    """Un seul résultat pour la démo : chaque règle est scannée dans son propre dossier, chemins préfixés par l'ID."""
    constats = []
    for prefixe, r in resultats:
        for c in r.constats:
            c.chemin = f"{prefixe}/{c.chemin}"
            constats.append(c)
    constats.sort(key=lambda c: (-c.gravite.rang, c.chemin, c.ligne, c.regle))
    premier = resultats[0][1]
    return Resultat(
        racine=racine, constats=constats, nb_fichiers=sum(r.nb_fichiers for _, r in resultats),
        regles_appliquees=premier.regles_appliquees, duree=sum(r.duree for _, r in resultats), date=premier.date,
        avertissements=sorted({a for _, r in resultats for a in r.avertissements}),
    )


def lancer(dossier: Path | None = None, garder: bool = False) -> BilanDemo:
    """Chaque règle a son petit projet (vulnerable/<ID>, sain/<ID>) : les règles de portée projet ne se mélangent pas."""
    debut = time.perf_counter()
    temporaire = dossier is None
    dossier = Path(tempfile.mkdtemp(prefix="ikerle-demo-")) if dossier is None else dossier
    dossier.mkdir(parents=True, exist_ok=True)
    try:
        valeurs = faux_secrets.generer()
        construire(dossier, valeurs)
        reglages = Reglages()
        ids = [r.id for r in regles_actives()]
        vulnerable = _fusionner([(i, scanner(dossier / "vulnerable" / i, reglages=reglages)) for i in ids], dossier / "vulnerable")
        sain = _fusionner([(i, scanner(dossier / "sain" / i, reglages=reglages)) for i in ids], dossier / "sain")
        manquees = []
        for regle in regles_actives():
            if not any(c.regle == regle.id and c.chemin.startswith(f"{regle.id}/") for c in vulnerable.constats):
                manquees.append(regle.id)
        faux_positifs = [
            f"{c.regle} {c.chemin}:{c.ligne}" for c in sain.constats if c.gravite == Gravite.CRITIQUE
        ]
        duree = time.perf_counter() - debut
        hook = essayer_hook(dossier / "depot-git")
        defauts = verifier_sarif(rapport.sarif(vulnerable))
        ia = essayer_ia(lambda: _fusionner([(i, scanner(dossier / "vulnerable" / i, reglages=reglages)) for i in ids],
                                           dossier / "vulnerable"), valeurs)
        return BilanDemo(dossier, vulnerable, sain, manquees, faux_positifs, duree, hook, defauts, ia, essayer_sonde(),
                         essayer_veille(dossier / "veille"))
    finally:
        if temporaire and not garder:
            shutil.rmtree(dossier, ignore_errors=True)
