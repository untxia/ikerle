"""Commandes ``ikerle``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from . import __version__, demo, rapport
from .modeles import Gravite
from .moteur import Reglages, enregistrer, journaliser, scanner
from .regles import CATALOGUE, FAMILLES

PREVUES = {
    "init": (2, "installe réglages, hook, GitHub Action, skill et section CLAUDE.md"),
    "sonde": (4, "campagne d'attaque contrôlée"),
    "deps": (2, "failles connues des dépendances (OSV.dev)"),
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
    if args.ia:
        print("ikerle : le triage IA (--ia) arrive en phase 3 ; scan sans IA, 0 token.", file=sys.stderr)
    reglages = Reglages.charger(racine)
    resultat = scanner(racine, seulement_modifies=args.changed, reglages=reglages)
    texte = rapport.rendre(resultat, args.format)
    if args.sortie:
        Path(args.sortie).write_text(texte + ("" if texte.endswith("\n") else "\n"), encoding="utf-8")
        print(f"Rapport écrit dans {args.sortie} · score {resultat.score}/100")
    else:
        print(texte)
    if not args.sans_ecriture:
        enregistrer(resultat, rapport.en_json(resultat))
    seuil = _seuil(args.echec_sur or reglages.echec_sur)
    return 1 if resultat.echoue(seuil) else 0


def cmd_rapport(args: argparse.Namespace) -> int:
    racine = Path(args.dossier).resolve()
    chemin = racine / ".ikerle" / "dernier-rapport.json"
    if args.format == "json" and chemin.is_file():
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
    print("Porte franchie." if bilan.porte_franchie else "Porte NON franchie.")
    if args.garder or dossier is not None:
        print(f"Projet de démonstration conservé dans {bilan.dossier}")
    return 0 if bilan.porte_franchie else 1


def cmd_prevue(args: argparse.Namespace) -> int:
    phase, description = PREVUES[args.commande]
    print(f"ikerle {args.commande} ({description}) arrive en phase {phase}.", file=sys.stderr)
    return 2


def analyseur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ikerle", description="Ikerle, chercheur en sécurité des agents IA. Règles fixes d'abord : 0 token.")
    p.add_argument("--version", action="version", version=f"ikerle {__version__}")
    sous = p.add_subparsers(dest="commande", required=True)

    s = sous.add_parser("scan", help="analyse code et configurations (0 token)")
    s.add_argument("dossier", nargs="?", default=".")
    s.add_argument("--changed", action="store_true", help="seulement les fichiers modifiés (git)")
    s.add_argument("--format", choices=["court", "markdown", "json"], default="court")
    s.add_argument("--sortie", help="écrire le rapport dans ce fichier")
    s.add_argument("--echec-sur", choices=["critique", "elevee", "moyenne", "faible"], help="code de sortie 1 à partir de cette gravité")
    s.add_argument("--ia", choices=["ollama", "haiku"], help="triage IA des cas douteux (phase 3)")
    s.add_argument("--budget", type=int, default=20000, help="plafond de tokens par scan (phase 3)")
    s.add_argument("--sans-ecriture", action="store_true", help="ne rien écrire dans .ikerle/")
    s.set_defaults(fonction=cmd_scan)

    r = sous.add_parser("rapport", help="rapport court, Markdown ou JSON")
    r.add_argument("dossier", nargs="?", default=".")
    r.add_argument("--format", choices=["court", "markdown", "json"], default="court")
    r.set_defaults(fonction=cmd_rapport)

    g = sous.add_parser("regles", help="liste les vérifications et leurs références OWASP")
    g.add_argument("--famille", help="une seule famille (A à K)")
    g.add_argument("--toutes", action="store_true", help="inclure les vérifications des phases suivantes")
    g.set_defaults(fonction=cmd_regles)

    d = sous.add_parser("demo", help="crée un faux projet vulnérable et le scanne")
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
