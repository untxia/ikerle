"""Lecture des configurations : serveurs MCP, réglages de Claude Code, définitions d'outils, dépendances.

Tout est lu sans rien exécuter : un dépôt tiers reste une donnée non fiable.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from .analyse import texte_entre_parentheses
from .modeles import Fichier, Projet

# ---------------------------------------------------------------------------
# JSON tolérant (JSONC de VS Code : commentaires et virgules finales)
# ---------------------------------------------------------------------------


def _sans_commentaires(texte: str) -> str:
    sortie, i, n, dans_chaine = [], 0, len(texte), False
    while i < n:
        c = texte[i]
        if dans_chaine:
            sortie.append(c)
            if c == "\\" and i + 1 < n:
                sortie.append(texte[i + 1])
                i += 1
            elif c == '"':
                dans_chaine = False
        elif c == '"':
            dans_chaine = True
            sortie.append(c)
        elif texte.startswith("//", i):
            fin = texte.find("\n", i)
            i = n if fin < 0 else fin
            continue
        elif texte.startswith("/*", i):
            fin = texte.find("*/", i + 2)
            sortie.append("\n" * texte.count("\n", i, n if fin < 0 else fin))
            i = n if fin < 0 else fin + 2
            continue
        else:
            sortie.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(sortie))


def lire_json(texte: str) -> Optional[object]:
    try:
        return json.loads(texte)
    except json.JSONDecodeError:
        try:
            return json.loads(_sans_commentaires(texte))
        except json.JSONDecodeError:
            return None


def ligne_de_cle(fichier: Fichier, cle: str, depuis: int = 0) -> int:
    """Ligne de ``"cle"`` dans un fichier JSON (1 si introuvable)."""
    pos = fichier.texte.find(f'"{cle}"', depuis)
    return fichier.ligne_de(pos) if pos >= 0 else 1


# ---------------------------------------------------------------------------
# Serveurs MCP déclarés
# ---------------------------------------------------------------------------

NOMS_CONFIG_MCP = re.compile(
    r"(^|/)(\.mcp\.json|mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.cursor/mcp\.json|\.vscode/mcp\.json)$"
)


@dataclass
class ServeurMCP:
    nom: str
    config: dict
    fichier: Fichier
    ligne: int

    @property
    def commande(self) -> str:
        c = self.config.get("command")
        return c if isinstance(c, str) else ""

    @property
    def args(self) -> list[str]:
        a = self.config.get("args")
        return [x for x in a if isinstance(x, str)] if isinstance(a, list) else []

    @property
    def url(self) -> str:
        u = self.config.get("url") or self.config.get("serverUrl")
        return u if isinstance(u, str) else ""


def est_config_mcp(fichier: Fichier) -> bool:
    return bool(NOMS_CONFIG_MCP.search(fichier.chemin)) or (fichier.extension == ".json" and '"mcpServers"' in fichier.texte)


def serveurs_mcp(fichier: Fichier) -> list[ServeurMCP]:
    if not est_config_mcp(fichier):
        return []
    donnees = lire_json(fichier.texte)
    if not isinstance(donnees, dict):
        return []
    blocs = []
    for cle in ("mcpServers", "servers"):
        if isinstance(donnees.get(cle), dict):
            blocs.append(donnees[cle])
    # ~/.claude.json : serveurs par projet
    projets = donnees.get("projects")
    if isinstance(projets, dict):
        blocs += [p["mcpServers"] for p in projets.values() if isinstance(p, dict) and isinstance(p.get("mcpServers"), dict)]
    serveurs = []
    for bloc in blocs:
        for nom, config in bloc.items():
            if isinstance(config, dict):
                serveurs.append(ServeurMCP(nom, config, fichier, ligne_de_cle(fichier, nom)))
    return serveurs


def tous_les_serveurs(projet: Projet) -> list[ServeurMCP]:
    serveurs = getattr(projet, "_serveurs_mcp", None)
    if serveurs is None:
        serveurs = [s for f in projet.fichiers for s in serveurs_mcp(f)]
        projet._serveurs_mcp = serveurs  # type: ignore[attr-defined]
    return serveurs


# ---------------------------------------------------------------------------
# Réglages de Claude Code
# ---------------------------------------------------------------------------

REGLAGES_CLAUDE = re.compile(r"(^|/)\.claude/settings(\.local)?\.json$")


def est_reglages_claude(fichier: Fichier) -> bool:
    return bool(REGLAGES_CLAUDE.search(fichier.chemin))


def reglages_claude(fichier: Fichier) -> dict:
    if not est_reglages_claude(fichier):
        return {}
    donnees = lire_json(fichier.texte)
    return donnees if isinstance(donnees, dict) else {}


def permissions(reglages: dict, cle: str) -> list[str]:
    bloc = reglages.get("permissions")
    if not isinstance(bloc, dict) or not isinstance(bloc.get(cle), list):
        return []
    return [x for x in bloc[cle] if isinstance(x, str)]


def commandes_hooks(reglages: dict) -> Iterator[str]:
    """Toutes les commandes des hooks (``hooks.<Evenement>[].hooks[].command``)."""
    hooks = reglages.get("hooks")
    if not isinstance(hooks, dict):
        return
    for groupes in hooks.values():
        if not isinstance(groupes, list):
            continue
        for groupe in groupes:
            if not isinstance(groupe, dict):
                continue
            for h in groupe.get("hooks", []) if isinstance(groupe.get("hooks"), list) else []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield h["command"]


def utilise_claude_code(projet: Projet) -> bool:
    return any(c == "CLAUDE.md" or c.startswith(".claude/") or c.endswith("/CLAUDE.md") for c in projet.tous_les_chemins)


# ---------------------------------------------------------------------------
# Définitions d'outils (serveurs MCP du projet et outils des agents)
# ---------------------------------------------------------------------------


@dataclass
class DefinitionOutil:
    nom: str
    description: str
    chemin: str
    ligne: int
    mcp: bool  # outil d'un serveur MCP (et pas seulement d'un agent)


_CHAINE = r"""(?P<q>["'`])(?P<texte>(?:\\.|(?!(?P=q)).)*?)(?P=q)"""
_APPEL_OUTIL_JS = re.compile(r"\.(?:tool|registerTool)\s*\(")
_LITTERAL = re.compile(_CHAINE, re.DOTALL)
_DESCRIPTION = re.compile(r"""["']?description["']?\s*:\s*""" + _CHAINE, re.DOTALL)
_NOM = re.compile(r"""["']?name["']?\s*:\s*["']([\w\-.:]+)["']""")
_SCHEMA = re.compile(r"""["']?(inputSchema|input_schema|parameters)["']?\s*:""")
SERVEUR_MCP_CODE = re.compile(r"\b(McpServer|FastMCP|Server)\s*\(|@modelcontextprotocol/sdk|from\s+mcp\b|import\s+mcp\b")


def _definitions_js(fichier: Fichier) -> Iterator[DefinitionOutil]:
    texte = fichier.texte
    vues: set[int] = set()
    for m in _APPEL_OUTIL_JS.finditer(texte):
        args = texte_entre_parentheses(texte, m.end() - 1)
        litteraux = list(_LITTERAL.finditer(args))
        if not litteraux:
            continue
        nom = litteraux[0].group("texte")
        d = _DESCRIPTION.search(args)
        description = d.group("texte") if d else (litteraux[1].group("texte") if len(litteraux) > 1 else "")
        vues.add(m.start())
        yield DefinitionOutil(nom, description, fichier.chemin, fichier.ligne_de(m.start()), True)
    mcp = bool(SERVEUR_MCP_CODE.search(texte))
    for d in _DESCRIPTION.finditer(texte):
        avant = texte[max(0, d.start() - 400): d.start()]
        apres = texte[d.end(): d.end() + 800]
        noms = list(_NOM.finditer(avant))
        if not noms or not _SCHEMA.search(avant + apres):
            continue
        if any(abs(p - d.start()) < 600 for p in vues):
            continue
        yield DefinitionOutil(noms[-1].group(1), d.group("texte"), fichier.chemin, fichier.ligne_de(d.start()), mcp)


def _definitions_py(fichier: Fichier) -> Iterator[DefinitionOutil]:
    arbre = fichier.ast
    if arbre is None:
        return
    mcp_fichier = bool(SERVEUR_MCP_CODE.search(fichier.texte))
    for n in ast.walk(arbre):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in n.decorator_list:
                appel = deco if isinstance(deco, ast.Call) else None
                cible = appel.func if appel else deco
                nom_deco = cible.attr if isinstance(cible, ast.Attribute) else cible.id if isinstance(cible, ast.Name) else ""
                if nom_deco != "tool":
                    continue
                nom, description = n.name, ast.get_docstring(n) or ""
                for k in appel.keywords if appel else []:
                    if k.arg == "name" and isinstance(k.value, ast.Constant):
                        nom = str(k.value.value)
                    if k.arg == "description" and isinstance(k.value, ast.Constant):
                        description = str(k.value.value)
                yield DefinitionOutil(nom, description, fichier.chemin, n.lineno, mcp_fichier)
        elif isinstance(n, ast.Call):
            f = n.func
            if (isinstance(f, ast.Attribute) and f.attr == "Tool") or (isinstance(f, ast.Name) and f.id == "Tool"):
                valeurs = {k.arg: k.value.value for k in n.keywords if isinstance(k.value, ast.Constant)}
                if isinstance(valeurs.get("name"), str):
                    yield DefinitionOutil(valeurs["name"], str(valeurs.get("description", "")), fichier.chemin, n.lineno, True)
        elif isinstance(n, ast.Dict):
            cles = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)}
            if {"name", "description"} <= cles.keys() and cles.keys() & {"input_schema", "inputSchema", "parameters"}:
                nom, desc = cles["name"], cles["description"]
                if isinstance(nom, ast.Constant) and isinstance(desc, ast.Constant):
                    yield DefinitionOutil(str(nom.value), str(desc.value), fichier.chemin, n.lineno, mcp_fichier)


def definitions_outils(fichier: Fichier) -> list[DefinitionOutil]:
    if fichier.est_python:
        return list(_definitions_py(fichier))
    if fichier.est_js or fichier.extension == ".json":
        return list(_definitions_js(fichier))
    return []


# ---------------------------------------------------------------------------
# Dépendances
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Dependance:
    ecosysteme: str  # « npm » ou « PyPI » (noms d'OSV.dev)
    nom: str
    version: str  # vide si non figée
    chemin: str
    ligne: int
    contrainte: str = ""  # texte d'origine (« ^1.2.0 », « >=2 », « latest »…)

    @property
    def cle(self) -> str:
        return f"{self.ecosysteme}/{self.nom}@{self.version}"


def _lire(racine: Path, chemin: str) -> str:
    try:
        return (racine / chemin).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _ligne(texte: str, aiguille: str) -> int:
    pos = texte.find(aiguille)
    return texte.count("\n", 0, pos) + 1 if pos >= 0 else 1


REQUIREMENTS = re.compile(r"(^|/)requirements[\w\-.]*\.(txt|in)$")
LIGNE_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(.*?)\s*(?:#.*)?$")


def dependances_directes(projet: Projet) -> list[Dependance]:
    """Dépendances déclarées (package.json, requirements*.txt, pyproject.toml), avec leur contrainte."""
    deps: list[Dependance] = []
    for chemin in projet.tous_les_chemins:
        nom = chemin.rsplit("/", 1)[-1]
        if nom == "package.json":
            texte = _lire(projet.racine, chemin)
            donnees = lire_json(texte)
            if not isinstance(donnees, dict):
                continue
            for bloc in ("dependencies", "devDependencies", "optionalDependencies"):
                for paquet, contrainte in (donnees.get(bloc) or {}).items() if isinstance(donnees.get(bloc), dict) else []:
                    if isinstance(contrainte, str):
                        deps.append(Dependance("npm", paquet, "", chemin, _ligne(texte, f'"{paquet}"'), contrainte.strip()))
        elif REQUIREMENTS.search(chemin):
            texte = _lire(projet.racine, chemin)
            for i, brute in enumerate(texte.splitlines(), 1):
                ligne = brute.strip()
                if not ligne or ligne.startswith(("#", "-", "git+", "http://", "https://", ".", "/")):
                    continue
                m = LIGNE_REQUIREMENT.match(ligne.split(";")[0])
                if m:
                    contrainte = m.group(3).strip()
                    version = contrainte[2:].strip() if contrainte.startswith("==") and "*" not in contrainte else ""
                    deps.append(Dependance("PyPI", m.group(1).lower(), version, chemin, i, contrainte))
        elif nom == "pyproject.toml":
            texte = _lire(projet.racine, chemin)
            try:
                donnees = tomllib.loads(texte)
            except tomllib.TOMLDecodeError:
                continue
            for spec in (donnees.get("project") or {}).get("dependencies", []) or []:
                m = LIGNE_REQUIREMENT.match(str(spec).split(";")[0])
                if m:
                    deps.append(Dependance("PyPI", m.group(1).lower(), "", chemin, _ligne(texte, m.group(1)), m.group(3).strip()))
    return deps


def dependances_verrouillees(projet: Projet) -> list[Dependance]:
    """Versions exactes installées (package-lock.json, poetry.lock, uv.lock, requirements*.txt avec ==)."""
    deps: list[Dependance] = []
    for chemin in projet.tous_les_chemins:
        nom = chemin.rsplit("/", 1)[-1]
        if nom == "package-lock.json":
            texte = _lire(projet.racine, chemin)
            donnees = lire_json(texte)
            if not isinstance(donnees, dict):
                continue
            paquets = donnees.get("packages")
            if isinstance(paquets, dict):
                for cle, info in paquets.items():
                    if cle and isinstance(info, dict) and isinstance(info.get("version"), str) and "node_modules/" in cle:
                        paquet = cle.rsplit("node_modules/", 1)[1]
                        deps.append(Dependance("npm", paquet, info["version"], chemin, _ligne(texte, f'"{cle}"')))
            else:
                def parcourir(bloc: dict) -> None:
                    for paquet, info in bloc.items():
                        if isinstance(info, dict) and isinstance(info.get("version"), str):
                            deps.append(Dependance("npm", paquet, info["version"], chemin, _ligne(texte, f'"{paquet}"')))
                            if isinstance(info.get("dependencies"), dict):
                                parcourir(info["dependencies"])
                if isinstance(donnees.get("dependencies"), dict):
                    parcourir(donnees["dependencies"])
        elif nom in ("poetry.lock", "uv.lock"):
            texte = _lire(projet.racine, chemin)
            try:
                donnees = tomllib.loads(texte)
            except tomllib.TOMLDecodeError:
                continue
            for p in donnees.get("package", []) or []:
                if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("version"), str):
                    if (p.get("source") or {}).get("virtual") or (p.get("source") or {}).get("editable"):
                        continue
                    deps.append(Dependance("PyPI", p["name"].lower(), p["version"], chemin, _ligne(texte, f'name = "{p["name"]}"')))
    deps += [d for d in dependances_directes(projet) if d.ecosysteme == "PyPI" and d.version and REQUIREMENTS.search(d.chemin)]
    uniques: dict[tuple, Dependance] = {}
    for d in deps:
        uniques.setdefault((d.ecosysteme, d.nom, d.version), d)
    return list(uniques.values())
