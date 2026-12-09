"""Sources de la veille : avis GitHub et OSV.dev, ramenés à une même forme (« menace »).

Le réseau ne sert qu'à lire des avis publics, à partir d'une liste de paquets IA et MCP surveillés :
aucun code ni nom de projet n'est envoyé. Le transport est remplaçable (tests, poste sans réseau) et
``importer`` lit un fichier d'avis téléchargé ailleurs (réponse de l'API GitHub ou d'OSV.dev).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Iterable, Optional

from ..osv import GRAVITES_GHSA, Transport, transport_http

URL_GITHUB = "https://api.github.com/advisories"
URL_OSV = "https://api.osv.dev/v1/query"

# Paquets surveillés : SDK de modèles, MCP, cadres d'agents, RAG. Une faille ici touche directement les agents.
SURVEILLES = {
    "npm": (
        "@modelcontextprotocol/sdk", "@modelcontextprotocol/inspector", "@modelcontextprotocol/server-filesystem",
        "mcp-remote", "@anthropic-ai/sdk", "@anthropic-ai/claude-code", "openai", "ai", "langchain", "@langchain/core",
        "@langchain/community", "llamaindex", "@mistralai/mistralai", "ollama",
    ),
    "PyPI": (
        "mcp", "fastmcp", "anthropic", "openai", "langchain", "langchain-core", "langchain-community",
        "langchain-experimental", "langgraph", "llama-index", "llama-index-core", "litellm", "crewai", "autogen",
        "pyautogen", "transformers", "gradio", "ollama", "vllm", "chromadb", "mistralai",
    ),
}
# Pour un fichier d'avis importé : on garde un avis s'il touche un paquet surveillé ou s'il parle d'IA.
MOTS_IA = re.compile(
    r"prompt[ _-]?injection|\bLLM\b|large language model|model context protocol|\bMCP\b|(?<!user[- ])\bagents?\b|langchain|"
    r"embedding|\bRAG\b|retrieval[- ]augmented|tool[ _-]call|function[ _-]call|jailbreak|\bAI\b|\bIA\b",
    re.IGNORECASE,
)
ECOSYSTEMES = {"npm": "npm", "pip": "PyPI", "pypi": "PyPI"}


def _gravite(texte: str) -> str:
    return GRAVITES_GHSA.get(str(texte or "").upper(), "moyenne")


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------


def depuis_github(avis: dict) -> list[dict]:
    """Un avis de l'API GitHub (``/advisories``) → une menace par paquet touché."""
    if avis.get("withdrawn_at"):
        return []
    ids = [i for i in (avis.get("ghsa_id"), avis.get("cve_id")) if i]
    source = {"nom": "GitHub", "id": avis.get("ghsa_id") or avis.get("cve_id") or "", "url": avis.get("html_url", ""),
              "date": str(avis.get("published_at") or avis.get("updated_at") or "")[:10]}
    menaces = []
    for v in avis.get("vulnerabilities") or []:
        paquet = v.get("package") or {}
        ecosysteme = ECOSYSTEMES.get(str(paquet.get("ecosystem", "")).lower())
        plage = v.get("vulnerable_version_range") or ""
        if not ecosysteme or not paquet.get("name") or not plage:
            continue
        corrigee = v.get("first_patched_version") or ""
        if isinstance(corrigee, dict):  # ancienne forme : {"identifier": "1.2.3"}
            corrigee = corrigee.get("identifier", "")
        menaces.append({
            "source": source, "ids": ids, "resume": (avis.get("summary") or "").strip()[:200],
            "texte": avis.get("description") or "", "gravite": _gravite(avis.get("severity")),
            "ecosysteme": ecosysteme, "paquet": paquet["name"], "plages": [plage], "corrigee": corrigee,
        })
    return menaces


def _plages_osv(ranges: list[dict]) -> tuple[list[str], str]:
    """Événements OSV (introduced / fixed / last_affected) → plages au format GitHub, et version corrigée."""
    def plage(debut: Optional[str], fin: str) -> str:
        return fin if debut in (None, "0", "0.0.0") else f">= {debut}, {fin}"

    plages, corrigee = [], ""
    for r in ranges:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        debut: Optional[str] = None
        for e in r.get("events") or []:
            if "introduced" in e:
                debut = str(e["introduced"])
            elif "fixed" in e or "last_affected" in e:
                plages.append(plage(debut, f"< {e['fixed']}" if "fixed" in e else f"<= {e['last_affected']}"))
                corrigee = str(e.get("fixed") or corrigee)
                debut = None
        if debut is not None:  # pas encore de version corrigée
            plages.append(plage(debut, ">= 0") if debut in ("0", "0.0.0") else f">= {debut}")
    return plages, corrigee


def depuis_osv(faille: dict) -> list[dict]:
    """Une faille OSV.dev (``/v1/vulns`` ou ``/v1/query``) → une menace par paquet touché."""
    if faille.get("withdrawn"):
        return []
    ids = [faille.get("id", "")] + [a for a in faille.get("aliases") or [] if a]
    references = [r.get("url", "") for r in faille.get("references") or [] if r.get("url")]
    source = {"nom": "OSV.dev", "id": faille.get("id", ""), "url": f"https://osv.dev/vulnerability/{faille.get('id', '')}",
              "date": str(faille.get("published") or faille.get("modified") or "")[:10]}
    gravite = _gravite((faille.get("database_specific") or {}).get("severity"))
    menaces = []
    for a in faille.get("affected") or []:
        paquet = a.get("package") or {}
        ecosysteme = ECOSYSTEMES.get(str(paquet.get("ecosystem", "")).lower())
        plages, corrigee = _plages_osv(a.get("ranges") or [])
        if not ecosysteme or not paquet.get("name") or not plages:
            continue
        menaces.append({
            "source": source, "ids": ids, "resume": (faille.get("summary") or faille.get("details") or "").strip()[:200],
            "texte": faille.get("details") or "", "gravite": gravite, "references": references[:3],
            "ecosysteme": ecosysteme, "paquet": paquet["name"], "plages": plages, "corrigee": corrigee,
        })
    return menaces


def normaliser(donnees) -> list[dict]:
    """Reconnaît la forme (liste GitHub, réponse OSV, faille seule) et rend les menaces."""
    if isinstance(donnees, dict):
        if "vulns" in donnees:
            elements = donnees["vulns"] or []
        elif "results" in donnees:  # réponse /v1/querybatch
            elements = [v for r in donnees["results"] or [] for v in r.get("vulns") or []]
        else:
            elements = [donnees]
    else:
        elements = list(donnees or [])
    menaces = []
    for e in elements:
        if not isinstance(e, dict):
            continue
        menaces += depuis_github(e) if "ghsa_id" in e and "vulnerabilities" in e else depuis_osv(e)
    return menaces


def surveille(menace: dict, paquets: dict[str, set[str]]) -> bool:
    if menace["paquet"].lower() in paquets.get(menace["ecosysteme"], set()):
        return True
    return bool(MOTS_IA.search(f"{menace['resume']} {menace.get('texte', '')}"))


def liste_surveillee(supplementaires: Iterable[tuple[str, str]] = ()) -> dict[str, set[str]]:
    paquets = {e: {p.lower() for p in noms} for e, noms in SURVEILLES.items()}
    for ecosysteme, nom in supplementaires:
        paquets.setdefault(ecosysteme, set()).add(nom.lower())
    return paquets


# ---------------------------------------------------------------------------
# Collecte
# ---------------------------------------------------------------------------


def collecter_github(paquets: dict[str, set[str]], depuis: str = "", transport: Transport = transport_http) -> list[dict]:
    menaces = []
    for ecosysteme, noms in paquets.items():
        parametres = {"ecosystem": "pip" if ecosysteme == "PyPI" else ecosysteme, "affects": ",".join(sorted(noms)),
                      "per_page": "100", "type": "reviewed"}
        if depuis:
            parametres["updated"] = f">={depuis}"
        reponse = transport(f"{URL_GITHUB}?{urllib.parse.urlencode(parametres)}", None)
        menaces += normaliser(reponse if isinstance(reponse, list) else reponse.get("items", []))
    return menaces


def collecter_osv(paquets: dict[str, set[str]], depuis: str = "", transport: Transport = transport_http) -> list[dict]:
    menaces = []
    for ecosysteme, noms in paquets.items():
        for nom in sorted(noms):
            reponse = transport(URL_OSV, {"package": {"name": nom, "ecosystem": ecosysteme}})
            for faille in (reponse.get("vulns") if isinstance(reponse, dict) else None) or []:
                if depuis and str(faille.get("modified", ""))[:10] < depuis:
                    continue
                menaces += [m for m in depuis_osv(faille) if m["paquet"].lower() == nom]
    return menaces


def collecter(paquets: dict[str, set[str]], depuis: str = "", transport: Transport = transport_http,
              sources: tuple[str, ...] = ("github", "osv")) -> tuple[list[dict], list[str]]:
    """Menaces de toutes les sources ; une source injoignable devient un avertissement, pas une erreur."""
    menaces, erreurs = [], []
    for nom, fonction in (("github", collecter_github), ("osv", collecter_osv)):
        if nom not in sources:
            continue
        try:
            menaces += fonction(paquets, depuis, transport)
        except (OSError, ValueError) as e:
            erreurs.append(f"{'GitHub' if nom == 'github' else 'OSV.dev'} injoignable ({type(e).__name__}: {str(e)[:120]})")
    return menaces, erreurs


def importer(chemin: Path) -> list[dict]:
    """Avis lus dans un fichier JSON (réponse GitHub ou OSV.dev enregistrée), sans réseau."""
    donnees = json.loads(Path(chemin).read_text(encoding="utf-8"))  # ikerle: ignore[D03, J01, C04] fichier d'avis choisi par l'utilisateur, normalisé champ par champ
    return normaliser(donnees)


def cle(menace: dict) -> list[str]:
    """Clés de dédoublonnage : un même avis vu par GitHub et OSV.dev (GHSA, CVE) n'est proposé qu'une fois."""
    return [f"{menace['ecosysteme']}/{menace['paquet'].lower()}:{i}" for i in menace["ids"] if i]


def premiere(menaces: list[dict], vus: Optional[set[str]] = None) -> list[dict]:
    """Garde la première menace de chaque avis et paquet, en écartant celles déjà vues."""
    vus = set(vus or ())
    retenues = []
    for m in menaces:
        cles = cle(m)
        if not cles or vus.intersection(cles):
            continue
        vus.update(cles)
        retenues.append(m)
    return retenues
