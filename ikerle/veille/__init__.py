"""Veille : nouvelles menaces sur les agents IA → règles proposées, testées, puis activées après accord.

Un passage de veille (``ikerle veille``, à lancer chaque mois) :

1. lit les avis récents (GitHub, OSV.dev, ou un fichier importé) sur les paquets IA et MCP surveillés ;
2. propose une règle par avis nouveau, avec un exemple vulnérable et un exemple sain générés ;
3. teste chaque règle sur ses deux exemples ; rien n'est activé sans ``ikerle veille --activer V001``.

Les règles actives tournent ensuite dans chaque ``ikerle scan``, à 0 token.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..osv import Transport, transport_http
from . import regles as R
from . import sources as S

FICHIER_ETAT = "etat.json"
INTERVALLE_JOURS = 31  # au-delà, le scan rappelle de relancer la veille
CONSIGNE_REDACTION = (Path(__file__).parent.parent / "prompts" / "veille-regle.md").read_text(encoding="utf-8").strip()


def lire_etat() -> dict:
    try:
        return json.loads((R.dossier_veille() / FICHIER_ETAT).read_text(encoding="utf-8"))  # ikerle: ignore[D03] état local de la veille
    except (OSError, ValueError):
        return {}


def ecrire_etat(etat: dict) -> None:
    R.dossier_veille().mkdir(parents=True, exist_ok=True)
    (R.dossier_veille() / FICHIER_ETAT).write_text(json.dumps(etat, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


@dataclass
class Passage:
    date: str
    source: str  # « réseau » ou chemin du fichier importé
    lues: int = 0  # menaces lues
    retenues: int = 0  # touchant un paquet surveillé ou parlant d'IA
    deja_vues: int = 0
    proposees: list[dict] = field(default_factory=list)  # règles écrites dans proposees/
    erreurs: list[str] = field(default_factory=list)

    def resume(self) -> str:
        lignes = [f"Veille du {self.date[:10]} ({self.source}) : {self.lues} avis lus, {self.retenues} sur des paquets IA ou MCP, "
                  f"{self.deja_vues} déjà connus, {len(self.proposees)} règle(s) proposée(s)."]
        for d in self.proposees:
            test = d.get("teste", {})
            lignes.append(f"  {d['id']}  {d['gravite']:<8} {'testée' if test.get('reussi') else 'à revoir'}  {d['titre']}")
            lignes.append(f"        source : {d['source'].get('nom')} {d['source'].get('id')} · correctif : {d['correctif']}")
        lignes += [f"  attention : {e}" for e in self.erreurs]
        if self.proposees:
            lignes.append(f"Rien n'est activé. Après relecture : ikerle veille --activer {self.proposees[0]['id']} (la règle est retestée avant).")
        return "\n".join(lignes)


def passer(menaces: list[dict], source: str, supplementaires: Iterable[tuple[str, str]] = (),
           erreurs: Optional[list[str]] = None, ecrire: bool = True) -> Passage:
    """Transforme les menaces lues en règles proposées (dédoublonnées, testées) et met à jour l'état."""
    etat = lire_etat()
    maintenant = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    p = Passage(maintenant, source, lues=len(menaces), erreurs=list(erreurs or []))
    paquets = S.liste_surveillee(supplementaires)
    retenues = [m for m in menaces if S.surveille(m, paquets)]
    p.retenues = len(retenues)
    vus = set(etat.get("vus", []))
    nouvelles = S.premiere(retenues, vus)
    p.deja_vues = p.retenues - len(nouvelles)
    for m in nouvelles:
        d = R.depuis_menace(m, R.prochain_id() if ecrire else f"V{900 + len(p.proposees):03d}")
        ok, detail = R.tester(d)
        d["teste"] = {"date": dt.date.today().isoformat(), "reussi": ok, "detail": detail}
        if ecrire:
            R.ecrire(d, "proposees")
        p.proposees.append(d)
        vus.update(S.cle(m))
    if ecrire:
        if not p.erreurs or p.lues:  # un passage sans réseau ni avis ne fait pas avancer la date
            etat["derniere"] = maintenant
        etat["vus"] = sorted(vus)
        etat.setdefault("passages", []).append({"date": maintenant, "source": source, "lus": p.lues, "proposees": [d["id"] for d in p.proposees],
                                                "erreurs": len(p.erreurs)})
        etat["passages"] = etat["passages"][-24:]
        ecrire_etat(etat)
        R.journaliser(f"veille {source} : {p.lues} avis lus, {len(p.proposees)} règle(s) proposée(s)")
    return p


def lancer(transport: Transport = transport_http, supplementaires: Iterable[tuple[str, str]] = (),
           sources: tuple[str, ...] = ("github", "osv"), ecrire: bool = True) -> Passage:
    """Passage par le réseau, depuis la date du dernier passage."""
    supplementaires = list(supplementaires)
    depuis = str(lire_etat().get("derniere", ""))[:10]
    menaces, erreurs = S.collecter(S.liste_surveillee(supplementaires), depuis, transport, sources)
    return passer(menaces, "réseau", supplementaires, erreurs, ecrire)


def importer(chemin: Path, supplementaires: Iterable[tuple[str, str]] = (), ecrire: bool = True) -> Passage:
    return passer(S.importer(chemin), str(chemin), supplementaires, ecrire=ecrire)


def rediger(texte: str, ia: str = "ollama", budget: int = 20000, ecrire: bool = True, **options) -> tuple[Optional[dict], str]:
    """Fait rédiger par l'IA une règle à partir d'un avis en texte libre ; la règle est testée puis proposée."""
    from ..moteur import IKERLE
    from ..triage_ia import TriageIA, lire_json
    R.dossier_veille().mkdir(parents=True, exist_ok=True)
    triage = TriageIA(R.dossier_veille(), IKERLE, ia, budget, **options)
    if not triage.disponible:
        return None, triage.message
    reponse = triage.demander(CONSIGNE_REDACTION, f"<avis>\n{texte[:12000]}\n</avis>", max_sortie=900)
    if ecrire:
        triage.enregistrer()
    bilan = f"{triage.fournisseur.nom} : {triage.jetons} token(s), {triage.depuis_cache} depuis le cache"
    d = lire_json(reponse or "")
    if not d:
        return None, f"réponse illisible ou budget atteint ({triage.message})"
    d = {k: v for k, v in d.items() if k in {
        "type", "titre", "gravite", "resume", "correctif", "ecosysteme", "paquet", "plages", "corrigee", "motif",
        "extensions", "condition", "message", "exemple_vulnerable", "exemple_sain"}}
    d.update({"id": R.prochain_id() if ecrire else "V999", "owasp": list(R.OWASP_DEPENDANCE) if d.get("type") == "dependance" else ["LLM01", "ASI01"],
              "source": {"nom": f"rédigée par {triage.fournisseur.nom}", "id": "texte fourni", "url": "", "date": dt.date.today().isoformat()},
              "etat": "proposee", "proposee_le": dt.date.today().isoformat()})
    if d.get("type") == "dependance" and d.get("plages"):
        R.exemples_dependance(d)
    ok, detail = R.tester(d)
    d["teste"] = {"date": dt.date.today().isoformat(), "reussi": ok, "detail": detail}
    if ecrire:
        R.ecrire(d, "proposees")
        R.journaliser(f"rédigée {d['id']} par l'IA ({bilan}), test : {detail}")
    return d, bilan


def resume() -> dict:
    """État de la veille pour les rapports et Zaindari : date du dernier passage, règles actives et proposées."""
    etat = lire_etat()
    derniere = str(etat.get("derniere", ""))
    jours = None
    if derniere:
        try:
            jours = (dt.date.today() - dt.date.fromisoformat(derniere[:10])).days
        except ValueError:
            jours = None
    return {
        "derniere": derniere,
        "jours": jours,
        "actives": [d["id"] for d in R.lire("actives")],
        "proposees": [d["id"] for d in R.lire("proposees")],
        "a_relancer": jours is not None and jours > INTERVALLE_JOURS,
    }


def liste() -> str:
    r = resume()
    lignes = [f"Veille : dossier {R.dossier_veille()}",
              "Dernier passage : " + (f"{r['derniere'][:10]} (il y a {r['jours']} jours)" if r["derniere"] else "jamais")]
    for etat, titre in (("actives", "Actives (appliquées à chaque scan)"), ("proposees", "Proposées (à relire puis activer)")):
        regles = R.lire(etat)
        lignes.append(f"\n{titre} : {len(regles)}")
        for d in regles:
            test = d.get("teste", {})
            lignes.append(f"  {d['id']}  {d.get('gravite', ''):<8} {'test réussi' if test.get('reussi') else 'test à revoir':<14} {d.get('titre', '')}")
            lignes.append(f"        {d.get('source', {}).get('nom', '')} {d.get('source', {}).get('id', '')} · {d.get('correctif', '')}")
    if r["a_relancer"]:
        lignes.append(f"\nDernier passage il y a plus de {INTERVALLE_JOURS} jours : relancer « ikerle veille ».")
    return "\n".join(lignes)


actives = R.actives
activer = R.activer
retirer = R.retirer
tester = R.tester
trouver = R.trouver
