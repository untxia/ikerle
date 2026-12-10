"""``ikerle init`` : ce qu'Ikerle propose d'installer dans un projet, montré d'abord, écrit seulement après validation.

Réglages, hook pre-commit, GitHub Action (SARIF vers l'onglet Security), refus de lire .env et ~/.ssh pour
Claude Code, skill, section du CLAUDE.md. Rien n'est écrasé : ce qui existe déjà devient une remarque.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Optional

from . import __version__
from .configs import lire_json, permissions
from .installation import COMPLETER, Ajout, Plan
from .regles.claude_code import DENY_ENV, DENY_SSH

MARQUE_CLAUDE = "## Sécurité (Ikerle)"
DEPOT = "https://github.com/untxia/ikerle"
DENY = ["Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)"]
COMMANDE_HOOK = "scan --changed --echec-sur critique --sans-ecriture"

HOOK = """#!/bin/sh
# Créé par ikerle init : bloque le commit si une faille critique apparaît dans les fichiers modifiés (0 token, quelques secondes).
# Pour passer outre une seule fois : git commit --no-verify (à éviter).
if command -v ikerle >/dev/null 2>&1; then
  IKERLE="ikerle"
else
  for p in python3 python py; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c "import ikerle" >/dev/null 2>&1; then IKERLE="$p -m ikerle"; break; fi
  done
fi
if [ -z "$IKERLE" ]; then
  echo "Ikerle introuvable : commit accepté sans vérification de sécurité (pip install \\"git+%(depot)s\\")." >&2
  exit 0
fi
if ! $IKERLE %(commande)s; then
  echo "Commit bloqué par Ikerle : corrige la faille critique, ou ignore-la avec une raison (ikerle: ignore[ID] raison)." >&2
  exit 1
fi
"""


def contenu_hook() -> str:
    return HOOK % {"depot": DEPOT, "commande": COMMANDE_HOOK}


def reference_publiee() -> str:
    """Empreinte du commit d'Ikerle installé s'il est déjà poussé (immuable), sinon l'étiquette ``v<version>``."""
    dossier = Path(__file__).resolve().parent.parent
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dossier, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
        distant = subprocess.run(["git", "branch", "-r", "--contains", "HEAD"], cwd=dossier, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return f"v{__version__}"
    if sha.returncode == 0 and distant.returncode == 0 and distant.stdout.strip():
        return sha.stdout.strip()
    return f"v{__version__}"


def workflow(reference: Optional[str] = None, version: str = __version__) -> str:
    reference = reference or reference_publiee()
    return f"""# Créé par ikerle init : scan de sécurité à chaque push et pull request (0 token).
# Les failles apparaissent dans l'onglet Security du dépôt ; une faille critique fait échouer la vérification.
name: ikerle
on:
  push:
  pull_request:
permissions:
  contents: read
  actions: read
  security-events: write
jobs:
  ikerle:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Installer Ikerle {version}
        run: pip install "ikerle @ git+{DEPOT}@{reference}"
      - name: Failles connues des dépendances (OSV.dev)
        continue-on-error: true
        run: ikerle deps . --format court
      - name: Scan
        run: ikerle scan . --format sarif --sortie ikerle.sarif --echec-sur critique
      - name: Envoyer les alertes à l'onglet Security
        if: always() && hashFiles('ikerle.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ikerle.sarif
          category: ikerle
"""


def reglages_json() -> str:
    return json.dumps({"exclure": [], "echec_sur": "critique", "ignorer": []}, ensure_ascii=False, indent=2) + "\n"


def reglages_claude() -> str:
    return json.dumps({"permissions": {"deny": DENY}}, ensure_ascii=False, indent=2) + "\n"


def section_claude() -> str:
    return "\n".join([
        MARQUE_CLAUDE,
        "",
        "- Vérifier la sécurité avec Ikerle (0 token) : `ikerle scan --changed` pendant le code, `ikerle scan . --echec-sur elevee` avant une mise en ligne.",
        "- Lire seulement les lignes signalées par le rapport court ; ne jamais recopier un secret (Ikerle les masque).",
        "- Aucun correctif appliqué sans mon accord. Une clé exposée se révoque d'abord, le code et l'historique se nettoient ensuite.",
        "- Ne jamais lire `.env` ni `~/.ssh`. Une alerte ignorée a une raison et une date d'expiration (`.ikerle.json`).",
        "- Le hook pre-commit bloque les failles critiques ; ne pas le contourner avec `--no-verify`.",
    ]) + "\n"


def _skill() -> Optional[str]:
    chemin = Path(__file__).resolve().parent.parent / "integrations" / "claude-code" / "skills" / "ikerle" / "SKILL.md"
    try:
        return chemin.read_text(encoding="utf-8")
    except OSError:
        return None


def chemin_hook(racine: Path) -> tuple[Optional[str], str]:
    """Chemin relatif du hook pre-commit (respecte core.hooksPath), ou la raison de ne pas le proposer."""
    try:
        r = subprocess.run(["git", "rev-parse", "--git-path", "hooks/pre-commit"], cwd=racine, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None, "git introuvable : hook pre-commit non proposé"
    if r.returncode != 0:
        return None, "pas de dépôt git : hook pre-commit non proposé (git init d'abord)"
    chemin = Path(r.stdout.strip())
    cible = (racine / chemin).resolve() if not chemin.is_absolute() else chemin.resolve()
    if not cible.is_relative_to(racine.resolve()):
        return None, f"dossier des hooks hors du projet ({cible.parent}) : y créer pre-commit à la main avec la ligne « ikerle {COMMANDE_HOOK} »"
    return cible.relative_to(racine.resolve()).as_posix(), ""


def plan(racine: Path) -> Plan:
    racine = racine.resolve()
    p = Plan(racine)
    p.ajouts.append(Ajout(".ikerle.json", reglages_json(), "réglages : dossiers exclus, alertes ignorées avec raison et date, blocage sur « critique »"))

    hook, raison = chemin_hook(racine)
    if hook:
        if (racine / hook).exists() and "ikerle" not in (racine / hook).read_text(encoding="utf-8", errors="replace"):
            p.remarques.append(f"un hook pre-commit existe déjà ({hook}) et n'est pas modifié : y ajouter la ligne « ikerle {COMMANDE_HOOK} || exit 1 »")
        p.ajouts.append(Ajout(hook, contenu_hook(), "bloque le commit si une faille critique apparaît (0 token, non suivi par git)", executable=True))
    else:
        p.remarques.append(raison)

    p.ajouts.append(Ajout(".github/workflows/ikerle.yml", workflow(), "scan à chaque push et pull request, alertes dans l'onglet Security (SARIF)"))

    reglages = racine / ".claude" / "settings.json"
    if reglages.is_file():
        donnees = lire_json(reglages.read_text(encoding="utf-8", errors="replace"))
        refus = [r.replace(" ", "") for r in permissions(donnees if isinstance(donnees, dict) else {}, "deny")]
        manque = [d for d, motif in zip(DENY, (DENY_ENV, DENY_ENV, DENY_SSH)) if not any(motif.match(r) for r in refus)]
        if not any(DENY_ENV.match(r) for r in refus) or not any(DENY_SSH.match(r) for r in refus):
            p.remarques.append(f".claude/settings.json existe et n'est pas modifié : ajouter dans permissions.deny {json.dumps(manque)} (F06)")
    p.ajouts.append(Ajout(".claude/settings.json", reglages_claude(), "Claude Code ne lit ni .env ni ~/.ssh (F06)"))

    skill = _skill()
    if skill:
        p.ajouts.append(Ajout(".claude/skills/ikerle/SKILL.md", skill, "« vérifie la sécurité » dans Claude Code lance la bonne commande Ikerle"))
    else:
        p.remarques.append(f"skill Claude Code introuvable dans cette installation : la copier depuis {DEPOT} (integrations/claude-code/skills/ikerle)")

    p.ajouts.append(Ajout("CLAUDE.md", section_claude(), "quand lancer Ikerle et les règles de sécurité, pour Claude Code et Buruzagi",
                          mode=COMPLETER, marque=MARQUE_CLAUDE, entete=f"# {racine.name}"))
    p.remarques.append("onglet Security : gratuit pour un dépôt public ; un dépôt privé demande GitHub Advanced Security, sinon l'envoi SARIF échoue sans bloquer")
    p.remarques.append("pour bloquer la fusion sur faille critique : rendre la vérification « ikerle » obligatoire dans les règles de protection de la branche")
    return p
