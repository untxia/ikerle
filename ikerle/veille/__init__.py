"""Veille : nouvelles menaces sur les agents IA → règles proposées, testées, puis activées après accord.

Un passage de veille (``ikerle veille``, à lancer chaque mois) :

1. lit les avis récents (GitHub, OSV.dev, ou un fichier importé) sur les paquets IA et MCP surveillés ;
2. regroupe les avis nouveaux par paquet : une règle proposée par paquet, avec un exemple vulnérable et un
   exemple sain générés (un avis nouveau sur un paquet déjà proposé complète sa règle) ;
3. teste chaque règle sur ses deux exemples ; rien n'est activé sans ``ikerle veille --activer V001``
   (ou ``--activer V001,V004``, ou ``--activer toutes``).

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
    nouvelles: int = 0  # avis nouveaux, répartis dans les règles proposées
    proposees: list[dict] = field(default_factory=list)  # règles écrites ou complétées dans proposees/
    regroupees: tuple[int, int] = (0, 0)  # anciennes règles proposées fusionnées par paquet : (avant, après)
    erreurs: list[str] = field(default_factory=list)

    def resume(self) -> str:
        repartis = (f"{self.nouvelles} nouveaux, regroupés en {len(self.proposees)} règle(s) proposée(s) (une par paquet)"
                    if self.nouvelles else "aucun avis nouveau")
        lignes = [f"Veille du {self.date[:10]} ({self.source}) : {self.lues} avis lus, {self.retenues} sur des paquets IA ou MCP, "
                  f"{self.deja_vues} déjà connus, {repartis}."]
        a_relire = self.proposees
        if self.regroupees[0]:
            lignes.append(f"Les {self.regroupees[0]} règles proposées par une version précédente sont regroupées en {self.regroupees[1]} "
                          "(une par paquet) ; les règles actives n'ont pas changé.")
            a_relire = R.lire("proposees")
            lignes.append(f"Règles proposées, à relire : {len(a_relire)}")
        for d in sorted(a_relire, key=lambda r: (-R.gravite(r.get("gravite", "")).rang, -len(R.avis_de(r)), r["id"])):
            lignes.append(ligne_regle(d))
        lignes += [f"  attention : {e}" for e in self.erreurs]
        if a_relire:
            exemple = ",".join(d["id"] for d in sorted(a_relire, key=lambda r: r["id"])[:2])
            lignes.append(f"Rien n'est activé. Après relecture : ikerle veille --activer {exemple} ou ikerle veille --activer toutes "
                          "(chaque règle est retestée avant). Une règle sur un paquet absent de tes projets ne signale rien et ne coûte rien.")
        return "\n".join(lignes)


def ligne_regle(d: dict) -> str:
    test = "testée" if d.get("teste", {}).get("reussi") else "à revoir"
    if d.get("type") == "dependance":
        nombre = len(R.avis_de(d))
        quoi = f"{d['paquet']} ({d['ecosysteme']}) : {nombre} avis" if nombre > 1 else d.get("titre", "")
        return f"  {d['id']}  {d.get('gravite', ''):<8} {test:<8}  {quoi} · {d.get('correctif', '')}"
    return f"  {d['id']}  {d.get('gravite', ''):<8} {test:<8}  {d.get('titre', '')} · {d.get('correctif', '')}"


def passer(menaces: list[dict], source: str, supplementaires: Iterable[tuple[str, str]] = (),
           erreurs: Optional[list[str]] = None, ecrire: bool = True) -> Passage:
    """Transforme les menaces lues en règles proposées (dédoublonnées, une par paquet, testées) et met à jour l'état."""
    etat = lire_etat()
    maintenant = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    p = Passage(maintenant, source, lues=len(menaces), erreurs=list(erreurs or []))
    if ecrire:
        p.regroupees = R.regrouper_proposees()
    paquets = S.liste_surveillee(supplementaires)
    retenues = [m for m in menaces if S.surveille(m, paquets)]
    p.retenues = len(retenues)
    vus = set(etat.get("vus", []))
    nouvelles = S.premiere(retenues, vus)
    p.deja_vues = p.retenues - len(nouvelles)
    p.nouvelles = len(nouvelles)
    par_paquet: dict[tuple[str, str], list[dict]] = {}
    for m in nouvelles:
        par_paquet.setdefault((m["ecosysteme"], m["paquet"].lower()), []).append(m)
        vus.update(S.cle(m))
    proposees = {R.paquet_de(d): d for d in R.lire("proposees") if R.paquet_de(d)} if ecrire else {}
    for cle_paquet, groupe in par_paquet.items():
        if cle_paquet in proposees:  # encore en attente de relecture : on la complète plutôt que d'en ajouter une
            d = R.ajouter_avis(proposees[cle_paquet], groupe)
        else:
            d = R.depuis_menaces(groupe, R.prochain_id() if ecrire else f"V{900 + len(p.proposees):03d}")
        ok, detail = R.tester(d)
        d["teste"] = {"date": dt.date.today().isoformat(), "reussi": ok, "detail": detail}
        if ecrire:
            R.ecrire(d, "proposees")
        p.proposees.append(d)
    if ecrire:
        if not p.erreurs or p.lues:  # un passage sans réseau ni avis ne fait pas avancer la date
            etat["derniere"] = maintenant
        etat["vus"] = sorted(vus)
        etat.setdefault("passages", []).append({"date": maintenant, "source": source, "lus": p.lues, "proposees": [d["id"] for d in p.proposees],
                                                "erreurs": len(p.erreurs)})
        etat["passages"] = etat["passages"][-24:]
        ecrire_etat(etat)
        R.journaliser(f"veille {source} : {p.lues} avis lus, {p.nouvelles} nouveaux, {len(p.proposees)} règle(s) proposée(s) ou complétée(s)")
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
    if (R.dossier_veille() / "proposees").is_dir():
        R.regrouper_proposees()
    r = resume()
    lignes = [f"Veille : dossier {R.dossier_veille()}",
              "Dernier passage : " + (f"{r['derniere'][:10]} (il y a {r['jours']} jours)" if r["derniere"] else "jamais")]
    for etat, titre in (("actives", "Actives (appliquées à chaque scan)"), ("proposees", "Proposées (à relire puis activer)")):
        regles = R.lire(etat)
        lignes.append(f"\n{titre} : {len(regles)}")
        lignes += [ligne_regle(d) for d in regles]
    if r["proposees"]:
        lignes.append("\nActiver : ikerle veille --activer V001,V002 ou --activer toutes. Détail d'une règle : "
                      f"{R.dossier_veille() / 'proposees'} (un fichier JSON par règle).")
    if r["a_relancer"]:
        lignes.append(f"\nDernier passage il y a plus de {INTERVALLE_JOURS} jours : relancer « ikerle veille ».")
    return "\n".join(lignes)


def ids_demandes(texte: str, etat: str) -> list[str]:
    """« V001,v004 » → [V001, V004] ; « toutes » → toutes les règles de l'état donné (proposées ou actives)."""
    if texte.strip().lower() in ("toutes", "tout", "all"):
        return [d["id"] for d in R.lire(etat)]
    return [i.strip().upper() for i in texte.replace(";", ",").split(",") if i.strip()]


actives = R.actives
activer = R.activer
retirer = R.retirer
tester = R.tester
trouver = R.trouver
