"""Commandes ``ikerle``."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from . import __version__, demarrage, demo, osv, rapport
from .configs import dependances_verrouillees
from .modeles import Gravite
from .moteur import Reglages, collecter, dossier_etat, enregistrer, journaliser, scanner
from .regles import CATALOGUE, FAMILLES, PAR_ID
from .regles.mcp import FICHIER_EMPREINTES, empreintes

FORMATS = ["court", "markdown", "json", "sarif"]
PREVUES = {
    "sonde": (4, "campagne d'attaque contrôlée"),
    "veille": (5, "nouvelles menaces, règles proposées"),
    "corrige": (5, "prépare le correctif d'une faille, pour validation"),
}


def _sortie_utf8() -> None:
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _seuil(texte: Optional[str]) -> Optional[Gravite]:
    return Gravite.depuis_texte(texte) if texte else None


def cmd_scan(args: argparse.Namespace) -> int:
    racine = Path(args.dossier).resolve()
    if not racine.is_dir():
        print(f"ikerle : dossier introuvable : {racine}", file=sys.stderr)
        return 2
    reglages = Reglages.charger(racine)
    resultat = scanner(racine, seulement_modifies=args.changed, reglages=reglages)
    if args.ia:
        from .revue import trier
        budget = args.budget if args.budget is not None else reglages.budget_tokens
        trier(resultat, args.ia, budget, enregistrer=not args.sans_ecriture)
    texte = rapport.rendre(resultat, args.format)
    if args.sortie:
        Path(args.sortie).write_text(texte + ("" if texte.endswith("\n") else "\n"), encoding="utf-8")
        print(f"Rapport écrit dans {args.sortie} · score {resultat.score}/100")
    else:
        print(texte)
    if not args.sans_ecriture:
        enregistrer(resultat, rapport.en_json(resultat))
        enregistrer_empreintes(racine, reglages, args.approuver_mcp)
    seuil = _seuil(args.echec_sur or reglages.echec_sur)
    return 1 if resultat.echoue(seuil) else 0


def enregistrer_empreintes(racine: Path, reglages: Reglages, approuver: bool = False) -> None:
    """Empreintes des serveurs MCP (E02) : enregistrées au premier scan, remplacées seulement avec --approuver-mcp."""
    chemin = racine / ".ikerle" / FICHIER_EMPREINTES
    if chemin.exists() and not approuver:
        return
    actuelles = empreintes(collecter(racine, reglages))
    if not actuelles and not chemin.exists():
        return
    donnees = {"date": datetime.now().astimezone().isoformat(timespec="seconds"), "empreintes": actuelles}
    (dossier_etat(racine) / FICHIER_EMPREINTES).write_text(json.dumps(donnees, ensure_ascii=False, indent=1), encoding="utf-8")
    if approuver:
        journaliser(racine, f"empreintes MCP approuvées : {len(actuelles)} serveur(s)")
        print(f"Empreintes de {len(actuelles)} serveur(s) MCP approuvées (E02).")


def cmd_deps(args: argparse.Namespace) -> int:
    racine = Path(args.dossier).resolve()
    if not racine.is_dir():
        print(f"ikerle : dossier introuvable : {racine}", file=sys.stderr)
        return 2
    reglages = Reglages.charger(racine)
    deps = dependances_verrouillees(collecter(racine, reglages))
    if not deps:
        print("Aucune version exacte trouvée (package-lock.json, poetry.lock, uv.lock, requirements*.txt avec ==) : rien à vérifier.")
        return 0
    if args.hors_ligne:
        cache = osv.lire_cache(racine)
        print(f"Hors ligne : cache OSV.dev du {str(cache.get('date', 'jamais'))[:10]}.")
    else:
        try:
            paquets = osv.interroger(deps)
        except OSError as e:
            print(f"ikerle : {e}. Le dernier cache reste utilisé ; relancer depuis un poste ou une GitHub Action qui joint api.osv.dev.", file=sys.stderr)
            return 2
        osv.ecrire_cache(racine, paquets, dossier_etat(racine))
        touches = sum(1 for v in paquets.values() if v)
        journaliser(racine, f"deps {len(deps)} dépendances interrogées sur OSV.dev, {touches} avec faille connue")
        print(f"{len(deps)} dépendances interrogées sur OSV.dev (noms et versions seulement), {touches} avec au moins une faille connue.")
    resultat = scanner(racine, regles=[PAR_ID["E07"]], reglages=reglages)
    print(rapport.rendre(resultat, args.format))
    return 1 if resultat.echoue(_seuil(args.echec_sur)) else 0


def cmd_init(args: argparse.Namespace) -> int:
    racine = Path(args.dossier).resolve()
    if not racine.is_dir():
        print(f"ikerle : dossier introuvable : {racine}", file=sys.stderr)
        return 2
    plan = demarrage.plan(racine)
    print(f"Ikerle init · {racine.name}")
    print("\n".join(plan.lignes()))
    if not plan.a_faire:
        print("Rien à créer : tout est déjà en place.")
        return 0
    if not args.appliquer:
        print(f"Rien n'est écrit. Pour créer les lignes « + » (aucun fichier existant n'est écrasé) : ikerle init {args.dossier} --appliquer")
        return 0
    ecrits = plan.appliquer()
    print(f"Écrit : {', '.join(ecrits)}")
    journaliser(racine, f"init : {', '.join(ecrits)}")
    if args.sans_scan:
        return 0
    reglages = Reglages.charger(racine)
    resultat = scanner(racine, reglages=reglages)
    enregistrer(resultat, rapport.en_json(resultat))
    enregistrer_empreintes(racine, reglages)
    print("Premier scan : " + rapport.court(resultat).splitlines()[0])
    return 0


def cmd_rapport(args: argparse.Namespace) -> int:
    racine = Path(args.dossier).resolve()
    chemin = racine / ".ikerle" / "dernier-rapport.json"
    if args.format == "json" and chemin.is_file() and not args.recalculer:
        print(chemin.read_text(encoding="utf-8"))
        return 0
    # Les autres formats sont recalculés : un scan coûte 0 token.
    resultat = scanner(racine)
    print(rapport.rendre(resultat, args.format))
    return 0


def cmd_regles(args: argparse.Namespace) -> int:
    regles = [r for r in CATALOGUE if args.toutes or r.active]
    if args.famille:
        regles = [r for r in regles if r.famille == args.famille.upper()]
    famille = None
    for r in regles:
        if r.famille != famille:
            famille = r.famille
            print(f"\n{famille}. {FAMILLES[famille]}")
        etat = "active" if r.active else f"phase {r.phase}"
        print(f"  {r.id}  {r.gravite.libelle:<8} {r.methode:<4} {etat:<8} {', '.join(r.owasp):<20} {r.titre}")
    actives = sum(1 for r in CATALOGUE if r.active)
    print(f"\n{actives} vérifications actives sur {len(CATALOGUE)} au catalogue.")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    dossier = Path(args.dossier).resolve() if args.dossier else None
    bilan = demo.lancer(dossier, garder=args.garder or dossier is not None)
    print(rapport.court(bilan.vulnerable))
    print()
    actives = len(bilan.vulnerable.regles_appliquees)
    trouvees = actives - len(bilan.manquees)
    print(f"Porte de la phase 1 : {trouvees}/{actives} règles déclenchées sur le projet vulnérable"
          + (f" (manquées : {', '.join(bilan.manquees)})" if bilan.manquees else ""))
    print(f"                      {len(bilan.faux_positifs_critiques)} faux positif critique sur le projet sain"
          + (f" ({'; '.join(bilan.faux_positifs_critiques)})" if bilan.faux_positifs_critiques else ""))
    print(f"                      {bilan.duree:.2f} s (limite {demo.DUREE_MAX:.0f} s)")
    if "erreur" in bilan.hook:
        print(f"Porte de la phase 2 : hook non essayé ({bilan.hook['erreur']})")
    else:
        print(f"Porte de la phase 2 : commit avec une clé en dur {'bloqué par le hook' if bilan.hook.get('bloque') else 'NON bloqué'}"
              + ("" if bilan.hook.get("bloque") else f" ({bilan.hook.get('message', '')[:200]})"))
        print(f"                      commit corrigé {'accepté' if bilan.hook.get('accepte') else 'refusé'}")
    print("                      SARIF 2.1.0 " + ("valide pour l'onglet Security" if not bilan.sarif else f"invalide : {'; '.join(bilan.sarif[:3])}"))
    ia = bilan.ia
    print(f"Porte de la phase 3 : 1er scan avec IA : {ia.get('cas', 0)} cas jugés en {ia.get('requetes_1', 0)} requêtes "
          f"(au plus {ia.get('lot_max', 0)} cas par requête), {ia.get('jetons_1', 0)} tokens (plafond {demo.BUDGET_IA})")
    print(f"                      2e scan identique : {ia.get('jetons_2', 0)} token, {ia.get('requetes_2', 0)} requête, "
          f"{ia.get('depuis_cache_2', 0)} cas repris du cache")
    print(f"                      {ia.get('secrets_envoyes', 0)} faux secret envoyé au modèle (faux Ollama local, aucun vrai modèle)")
    print("Porte franchie." if bilan.porte_franchie else "Porte NON franchie.")
    if args.garder or dossier is not None:
        print(f"Projet de démonstration conservé dans {bilan.dossier}")
    return 0 if bilan.porte_franchie else 1


def cmd_prevue(args: argparse.Namespace) -> int:
    phase, description = PREVUES[args.commande]
    print(f"ikerle {args.commande} ({description}) arrive en phase {phase}.", file=sys.stderr)
    return 2


def _commandes_phase_2(sous: argparse._SubParsersAction) -> None:
    i = sous.add_parser("init", help="installe réglages, hook, GitHub Action, skill et section CLAUDE.md (plan montré d'abord)")
    i.add_argument("dossier", nargs="?", default=".")
    i.add_argument("--appliquer", action="store_true", help="créer les fichiers proposés (sans rien écraser)")
    i.add_argument("--sans-scan", action="store_true", help="ne pas lancer le premier scan après --appliquer")
    i.set_defaults(fonction=cmd_init)

    d = sous.add_parser("deps", help="failles connues des dépendances (OSV.dev)")
    d.add_argument("dossier", nargs="?", default=".")
    d.add_argument("--hors-ligne", action="store_true", help="n'utiliser que le dernier cache, sans réseau")
    d.add_argument("--format", choices=FORMATS, default="court")
    d.add_argument("--echec-sur", choices=["critique", "elevee", "moyenne", "faible"], help="code de sortie 1 à partir de cette gravité")
    d.set_defaults(fonction=cmd_deps)


def analyseur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ikerle", description="Ikerle, chercheur en sécurité des agents IA. Règles fixes d'abord : 0 token.")
    p.add_argument("--version", action="version", version=f"ikerle {__version__}")
    sous = p.add_subparsers(dest="commande", required=True)

    s = sous.add_parser("scan", help="analyse code et configurations (0 token)")
    s.add_argument("dossier", nargs="?", default=".")
    s.add_argument("--changed", action="store_true", help="seulement les fichiers modifiés (git)")
    s.add_argument("--format", choices=FORMATS, default="court")
    s.add_argument("--sortie", help="écrire le rapport dans ce fichier")
    s.add_argument("--echec-sur", choices=["critique", "elevee", "moyenne", "faible"], help="code de sortie 1 à partir de cette gravité")
    s.add_argument("--ia", choices=["ollama", "haiku"], help="triage IA des cas « à vérifier » : Ollama local d'abord, Haiku en secours")
    s.add_argument("--budget", type=int, help="plafond de tokens par scan, arrêt net au-delà (défaut : budget_tokens des réglages, 20000)")
    s.add_argument("--sans-ecriture", action="store_true", help="ne rien écrire dans .ikerle/")
    s.add_argument("--approuver-mcp", action="store_true", help="enregistrer l'état actuel des serveurs MCP comme approuvé (E02)")
    s.set_defaults(fonction=cmd_scan)

    r = sous.add_parser("rapport", help="rapport court, Markdown, JSON ou SARIF")
    r.add_argument("dossier", nargs="?", default=".")
    r.add_argument("--format", choices=FORMATS, default="court")
    r.add_argument("--recalculer", action="store_true", help="refaire le scan même si un rapport JSON existe")
    r.set_defaults(fonction=cmd_rapport)

    _commandes_phase_2(sous)

    g = sous.add_parser("regles", help="liste les vérifications et leurs références OWASP")
    g.add_argument("--famille", help="une seule famille (A à K)")
    g.add_argument("--toutes", action="store_true", help="inclure les vérifications des phases suivantes")
    g.set_defaults(fonction=cmd_regles)

    d = sous.add_parser("demo", help="crée un faux projet vulnérable, le scanne et essaie le hook (portes des phases 1 et 2)")
    d.add_argument("--dossier", help="créer le projet ici au lieu d'un dossier temporaire")
    d.add_argument("--garder", action="store_true", help="conserver le projet de démonstration")
    d.set_defaults(fonction=cmd_demo)

    for nom, (phase, description) in PREVUES.items():
        x = sous.add_parser(nom, help=f"{description} (phase {phase})")
        x.set_defaults(fonction=cmd_prevue)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    _sortie_utf8()
    parseur = analyseur()
    args, inconnus = parseur.parse_known_args(argv)
    if inconnus and args.fonction is not cmd_prevue:
        parseur.error(f"arguments non reconnus : {' '.join(inconnus)}")
    return args.fonction(args)


if __name__ == "__main__":
    sys.exit(main())
