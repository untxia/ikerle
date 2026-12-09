"""``ikerle corrige`` : prépare le correctif de chaque faille, sans jamais toucher au projet sans accord.

Pour chaque faille ouverte, une proposition : une phrase d'explication, un patch (diff, secrets masqués)
et sa preuve. Le patch vient d'une règle fixe quand le correctif est mécanique (0 token) ; sinon, avec
``--ia``, le modèle réécrit les 10 lignes autour de la faille, sous plafond de tokens.

Les propositions sont gardées dans ``.ikerle/correctifs/``. ``--appliquer ID`` écrit le fichier seulement
si personne ne l'a modifié depuis, puis rescanne avec la même règle : si la faille est encore là, le
fichier est remis dans son état d'origine.
"""

from __future__ import annotations

import datetime as dt
import difflib
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

from .analyse import entropie
from .modeles import Constat, Profil
from .moteur import IKERLE, Resultat, dossier_etat, journaliser, scanner
from .triage_ia import TriageIA, lire_json, masquer_texte

DOSSIER = "correctifs"
CONSIGNE_IA = (Path(__file__).parent / "prompts" / "corrige.md").read_text(encoding="utf-8").strip()
AVANT, APRES = 4, 5  # lignes gardées autour de la faille pour l'IA
ORIGINES_DEFAUT = "http://localhost:3000"


@dataclass
class Proposition:
    id: str
    regle: str
    gravite: str
    chemin: str  # fichier où se trouve la faille
    ligne: int
    message: str
    explication: str
    cible: str = ""  # fichier modifié ou créé (souvent le même)
    nouveau: bool = False  # le correctif crée un fichier
    empreinte: str = ""  # sha256 du fichier cible au moment de la proposition (« » s'il n'existe pas)
    origine: str = "aucune"  # « règle fixe », « IA » ou « aucune » (correctif à écrire à la main)
    diff: str = ""  # masqué
    date: str = ""

    @property
    def preuve(self) -> str:
        if self.origine == "aucune":
            return f"après correction à la main, « ikerle scan » ne doit plus signaler {self.regle} dans {self.chemin}"
        return (f"--appliquer rescanne le projet avec {self.regle} : la faille doit disparaître de {self.chemin}, "
                "sinon le fichier est remis en l'état")


# ---------------------------------------------------------------------------
# Correctifs fixes (0 token)
# ---------------------------------------------------------------------------

Correction = tuple[str, str, str]  # (fichier cible, nouveau contenu, explication)


def _lire(racine: Path, chemin: str) -> Optional[str]:
    try:
        return (racine / chemin).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _avec_import_os(texte: str) -> str:
    if re.search(r"^\s*(import os\b|from os import)", texte, re.M):
        return texte
    lignes = texte.splitlines(keepends=True)
    position = next((i for i, x in enumerate(lignes) if re.match(r"(import|from)\s", x) and not x.startswith("from __future__")), None)
    if position is None:
        position = next((i + 1 for i in range(len(lignes) - 1, -1, -1) if lignes[i].startswith("from __future__")), 0)
    return "".join(lignes[:position] + ["import os\n"] + lignes[position:])


def _remplacer_ligne(texte: str, ligne: int, nouvelle: str) -> str:
    lignes = texte.splitlines(keepends=True)
    fin = "\n" if lignes[ligne - 1].endswith("\n") else ""
    lignes[ligne - 1] = nouvelle.rstrip("\n") + fin
    return "".join(lignes)


def _nom_variable(ligne: str, debut: int, valeur: str) -> str:
    if valeur.startswith("sk-ant-"):
        return "ANTHROPIC_API_KEY"
    if valeur.startswith("sk-"):
        return "OPENAI_API_KEY"
    m = re.search(r"""['"]?([A-Za-z_][\w-]*)['"]?\s*[:=]\s*$""", ligne[:debut - 1])
    return re.sub(r"\W", "_", m.group(1)).upper() if m else "CLE_API"


def _secret_en_variable(racine: Path, c: Constat) -> Optional[Correction]:
    texte = _lire(racine, c.chemin)
    extension = Path(c.chemin).suffix.lower()
    if texte is None or c.ligne < 1 or extension not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return None
    ligne = texte.splitlines()[c.ligne - 1]
    litteraux = [m for m in re.finditer(r"""(["'`])([^"'`\n]{16,})\1""", ligne) if entropie(m.group(2)) >= 3.0]
    if not litteraux:
        return None
    m = max(litteraux, key=lambda x: entropie(x.group(2)))
    nom = _nom_variable(ligne, m.start(2), m.group(2))
    lecture = f'os.environ["{nom}"]' if extension == ".py" else f"process.env.{nom}"
    nouveau = _remplacer_ligne(texte, c.ligne, ligne[:m.start()] + lecture + ligne[m.end():])
    if extension == ".py":
        nouveau = _avec_import_os(nouveau)
    return c.chemin, nouveau, (f"La clé sort du code : elle est lue dans la variable d'environnement {nom} (à mettre dans .env, hors de git). "
                               "Elle reste dans l'historique git : la révoquer et en créer une nouvelle.")


def _deny_claude(racine: Path, c: Constat) -> Optional[Correction]:
    cible = ".claude/settings.json"
    texte = _lire(racine, cible)
    try:
        donnees = json.loads(texte) if texte else {}  # ikerle: ignore[D03] réglages Claude Code du projet, réécrits seulement après accord
    except ValueError:
        return None
    if not isinstance(donnees, dict):
        return None
    refus = donnees.setdefault("permissions", {}).setdefault("deny", [])
    for r in ("Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)"):
        if r not in refus:
            refus.append(r)
    return cible, json.dumps(donnees, ensure_ascii=False, indent=2) + "\n", \
        "Claude Code ne pourra plus lire .env ni ~/.ssh, même si une instruction cachée le lui demande."


def _rls_supabase(racine: Path, c: Constat) -> Optional[Correction]:
    m = re.search(r"table (\S+) créée", c.message)
    if not m:
        return None
    table = m.group(1)
    dossier = str(Path(c.chemin).parent).replace("\\", "/")
    horodatage = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    cible = f"{dossier}/{horodatage}_rls_{table.split('.')[-1]}.sql"
    contenu = (f"-- Correctif préparé par ikerle corrige : sans RLS, la table {table} est lisible par tous avec la clé publique.\n"
               f"alter table {table} enable row level security;\n"
               "-- Puis une politique par usage, par exemple (à adapter) :\n"
               f"-- create policy \"lecture par le propriétaire\" on {table} for select using (auth.uid() = user_id);\n")
    return cible, contenu, f"Nouvelle migration qui active RLS sur {table} ; sans politique, plus personne ne lit la table avec la clé publique."


def _cors(racine: Path, c: Constat) -> Optional[Correction]:
    texte = _lire(racine, c.chemin)
    if texte is None or c.ligne < 1:
        return None
    ligne = texte.splitlines()[c.ligne - 1]
    py = f'os.environ.get("ORIGINES_AUTORISEES", "{ORIGINES_DEFAUT}").split(",")'
    js = f'(process.env.ORIGINES_AUTORISEES ?? "{ORIGINES_DEFAUT}").split(",")'
    remplacements = [
        (r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]""", f"allow_origins={py}"),
        (r"""\bCORS\(\s*app\s*\)""", f"CORS(app, origins={py})"),
        (r"""\borigin\s*:\s*(['"]\*['"]|true\b)""", f"origin: {js}"),
        (r"""\bcors\(\s*\)""", f"cors({{ origin: {js} }})"),
    ]
    for motif, par in remplacements:
        nouvelle, n = re.subn(motif, lambda _m: par, ligne)
        if n:
            nouveau = _remplacer_ligne(texte, c.ligne, nouvelle)
            if "os.environ" in par:
                nouveau = _avec_import_os(nouveau)
            return c.chemin, nouveau, (f"Seules les origines listées dans ORIGINES_AUTORISEES (par défaut {ORIGINES_DEFAUT}) "
                                       "peuvent appeler la route IA depuis un navigateur.")
    return None


def _sur_la_ligne(motif: str, par: str, explication: str) -> Callable[[Path, Constat], Optional[Correction]]:
    def corriger(racine: Path, c: Constat) -> Optional[Correction]:
        texte = _lire(racine, c.chemin)
        if texte is None or c.ligne < 1:
            return None
        ligne = texte.splitlines()[c.ligne - 1]
        nouvelle, n = re.subn(motif, par, ligne)
        return (c.chemin, _remplacer_ligne(texte, c.ligne, nouvelle), explication) if n else None
    return corriger


FIXES: dict[str, Callable[[Path, Constat], Optional[Correction]]] = {
    "A01": _secret_en_variable,
    "A08": _secret_en_variable,
    "F06": _deny_claude,
    "G01": _rls_supabase,
    "I05": _cors,
    # ikerle: ignore[F01] motif qui retire l'option dangereuse, pas un lancement d'agent
    "F01": _sur_la_ligne(r'"bypassPermissions"|\s*--dangerously-skip-permissions', lambda m: '"default"' if "bypass" in m.group(0) else "",
                         "Claude Code redemande confirmation avant les commandes et les écritures."),
    "C07": _sur_la_ligne(r"yaml\.load\(([^,()]+?)(\s*,\s*Loader\s*=\s*[\w.]+)?\)", r"yaml.safe_load(\1)",
                         "yaml.safe_load ne fabrique que des données simples : un YAML piégé ne peut plus lancer de code."),
    "D01": _sur_la_ligne(r"\.innerHTML\s*=", ".textContent =",
                         "La réponse est affichée comme du texte : une balise <script> ou <img onerror> renvoyée par le modèle ne s'exécute plus."),
}


# ---------------------------------------------------------------------------
# Correctif rédigé par l'IA (10 lignes)
# ---------------------------------------------------------------------------


def _par_ia(racine: Path, c: Constat, triage: TriageIA, correctif: str) -> Optional[Correction]:
    texte = _lire(racine, c.chemin)
    if texte is None or c.ligne < 1:
        return None
    lignes = texte.splitlines(keepends=True)
    debut, fin = max(0, c.ligne - 1 - AVANT), min(len(lignes), c.ligne + APRES)
    morceau = "".join(lignes[debut:fin])
    if masquer_texte(morceau) != morceau:
        return None  # un secret dans l'extrait : il ne part pas au modèle, correctif à la main
    demande = (f"Faille {c.regle} dans {c.chemin} ligne {c.ligne - debut} de l'extrait : {c.message}\n"
               f"Correctif attendu : {correctif}\n<extrait>\n{morceau}</extrait>")
    d = lire_json(triage.demander(CONSIGNE_IA, demande, max_sortie=700) or "") or {}
    remplacement = d.get("lignes")
    if not isinstance(remplacement, str) or not remplacement.strip() or remplacement.strip() == morceau.strip():
        return None
    if not remplacement.endswith("\n") and morceau.endswith("\n"):
        remplacement += "\n"
    explication = " ".join(str(d.get("explication", "")).split()[:40]) or correctif
    return c.chemin, "".join(lignes[:debut]) + remplacement + "".join(lignes[fin:]), explication


# ---------------------------------------------------------------------------
# Propositions
# ---------------------------------------------------------------------------


def _empreinte(texte: Optional[str]) -> str:
    return hashlib.sha256(texte.encode("utf-8")).hexdigest() if texte is not None else ""


def _identifiant(c: Constat) -> str:
    return f"{c.regle}-{hashlib.sha1(f'{c.chemin}:{c.ligne}:{c.message}'.encode('utf-8')).hexdigest()[:6]}"


def _diff(avant: Optional[str], apres: str, cible: str) -> str:
    lignes = difflib.unified_diff((avant or "").splitlines(keepends=True), apres.splitlines(keepends=True),
                                  fromfile="/dev/null" if avant is None else f"a/{cible}", tofile=f"b/{cible}")
    return masquer_texte("".join(lignes))


def proposer(resultat: Resultat, regle: Optional[str] = None, triage: Optional[TriageIA] = None,
             maximum: int = 20) -> tuple[list[Proposition], dict[str, str]]:
    """Propositions pour les failles ouvertes (les plus graves d'abord) ; rend aussi les nouveaux contenus par id."""
    racine = resultat.racine
    par_id = resultat.profil.par_id
    propositions, contenus = [], {}
    maintenant = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    for c in [c for c in resultat.ouverts if not regle or c.regle == regle.upper()][:maximum]:
        correctif = c.correctif or (par_id[c.regle].correctif if c.regle in par_id else "")
        p = Proposition(_identifiant(c), c.regle, c.gravite.libelle, c.chemin, c.ligne, c.message, correctif, date=maintenant)
        correction, origine = None, "aucune"
        if c.regle in FIXES:
            correction, origine = FIXES[c.regle](racine, c), "règle fixe"
        if correction is None and triage is not None and triage.disponible:
            correction, origine = _par_ia(racine, c, triage, correctif), "IA"
        if correction is not None:
            cible, nouveau, explication = correction
            avant = _lire(racine, cible)
            p.cible, p.nouveau, p.empreinte, p.origine = cible, avant is None, _empreinte(avant), origine
            p.explication, p.diff = explication, _diff(avant, nouveau, cible)
            contenus[p.id] = nouveau
        propositions.append(p)
    return propositions, contenus


def enregistrer(racine: Path, propositions: list[Proposition], contenus: dict[str, str]) -> Path:
    dossier = dossier_etat(racine) / DOSSIER
    dossier.mkdir(exist_ok=True)
    for p in propositions:
        (dossier / f"{p.id}.json").write_text(json.dumps(asdict(p), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        if p.id in contenus:
            (dossier / f"{p.id}.apres").write_text(contenus[p.id], encoding="utf-8")
            (dossier / f"{p.id}.diff").write_text(p.diff, encoding="utf-8")
    journaliser(racine, f"corrige : {len(propositions)} proposition(s), {len(contenus)} avec patch")
    return dossier


def appliquer(racine: Path, id_: str, profil: Profil = IKERLE) -> tuple[bool, str]:
    """Écrit le correctif si le fichier n'a pas bougé, rescanne, et remet le fichier en l'état si la faille reste."""
    dossier = racine / ".ikerle" / DOSSIER
    try:
        p = Proposition(**json.loads((dossier / f"{id_}.json").read_text(encoding="utf-8")))  # ikerle: ignore[D03] proposition écrite par ikerle corrige
        nouveau = (dossier / f"{id_}.apres").read_text(encoding="utf-8")
    except (OSError, ValueError, TypeError):
        return False, f"{id_} : proposition introuvable ou sans patch dans {dossier} (lancer d'abord « ikerle corrige »)"
    chemin = racine / p.cible
    avant = _lire(racine, p.cible)
    if _empreinte(avant) != p.empreinte:
        return False, f"{p.cible} a changé depuis la proposition : rien n'est écrit, relancer « ikerle corrige »"
    copie = f"copie d'origine : .ikerle/{DOSSIER}/{id_}.avant"
    if avant is not None and masquer_texte(avant) != avant:
        copie = "pas de copie : le fichier contenait un secret, git garde l'ancienne version"
    elif avant is not None:
        (dossier / f"{id_}.avant").write_text(avant, encoding="utf-8")
    regle = profil.par_id.get(p.regle)
    if regle is None:
        return False, f"règle {p.regle} inconnue"

    def compter() -> int:
        return sum(1 for c in scanner(racine, regles=[regle], profil=profil).ouverts if c.chemin == p.chemin and c.message == p.message)

    avant_compte = compter()
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(nouveau, encoding="utf-8")
    apres_compte = compter()
    if apres_compte >= avant_compte and avant_compte > 0:
        if avant is None:
            chemin.unlink()
        else:
            chemin.write_text(avant, encoding="utf-8")
        journaliser(racine, f"corrige {id_} essayé puis annulé : {p.regle} toujours signalée dans {p.chemin}")
        return False, f"{id_} annulé : {p.regle} est toujours signalée dans {p.chemin}, {p.cible} est remis en l'état"
    journaliser(racine, f"corrige {id_} appliqué à {p.cible} ({p.origine}) : {p.regle} n'est plus signalée")
    return True, (f"{id_} appliqué à {p.cible} : {p.regle} n'est plus signalée dans {p.chemin} (rescan). "
                  f"{copie[0].upper()}{copie[1:]}. Lancer ensuite les tests du projet.")


def court(propositions: list[Proposition], ecrit: bool) -> str:
    if not propositions:
        return "Aucune faille ouverte : rien à corriger."
    avec = [p for p in propositions if p.origine != "aucune"]
    lignes = [f"{len(propositions)} faille(s) · {len(avec)} correctif(s) prêts · {len(propositions) - len(avec)} à faire à la main"]
    for p in propositions:
        lignes += ["", f"{p.id}  {p.gravite}  {p.chemin}:{p.ligne}  [{p.origine if p.origine != 'aucune' else 'à la main'}]",
                   f"  Pourquoi : {p.message}", f"  Correctif : {p.explication}"]
        if p.diff:
            lignes += ["  " + x for x in p.diff.rstrip("\n").splitlines()[:40]]
        lignes.append(f"  Preuve : {p.preuve}")
    if avec:
        lignes += ["", "Rien n'est modifié. Pour appliquer un correctif après relecture : ikerle corrige --appliquer " + avec[0].id
                   + ("" if ecrit else " (relancer sans --sans-ecriture pour garder les propositions)")]
    return "\n".join(lignes)
