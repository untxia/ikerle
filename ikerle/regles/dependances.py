"""Famille E, côté dépendances et installation : E07 (OSV.dev, via ``ikerle deps``), E08 à E10 (LLM03, ASI04)."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterator

from ..analyse import chercher
from ..configs import dependances_directes, dependances_verrouillees
from ..modeles import Confiance, Constat, Fichier, Gravite, Projet, Regle
from ..osv import lire_cache

OWASP = ("LLM03", "ASI04")
G = Gravite

ORDRE = {"critique": Gravite.CRITIQUE, "élevée": Gravite.ELEVEE, "moyenne": Gravite.MOYENNE, "faible": Gravite.FAIBLE}


def _e07(projet: Projet) -> Iterator[Constat]:
    cache = lire_cache(projet.racine)
    if not cache:
        return
    paquets = cache["paquets"]
    date = str(cache.get("date", ""))[:10]
    for d in dependances_verrouillees(projet):
        failles = paquets.get(d.cle) or []
        if not failles:
            continue
        gravites = [ORDRE.get(f.get("gravite", ""), Gravite.ELEVEE) for f in failles]
        gravite = max(gravites, key=lambda g: g.rang)
        noms = ", ".join((f.get("cve") or f.get("id", "?")) for f in failles[:3]) + (f" et {len(failles) - 3} de plus" if len(failles) > 3 else "")
        corriges = sorted({f["corrige"] for f in failles if f.get("corrige")}, key=lambda v: [int(x) if x.isdigit() else 0 for x in v.split(".")])
        conseil = f" ; corrigé en {corriges[-1]}" if corriges else ""
        yield E07.constat(d.chemin, d.ligne, f"{d.nom} {d.version} : {len(failles)} faille(s) connue(s) ({noms}){conseil} (OSV.dev, {date})",
                          gravite=gravite)


E07 = Regle(
    id="E07",
    titre="Dépendance avec une faille connue (base OSV.dev)",
    gravite=Gravite.ELEVEE,
    owasp=OWASP,
    methode="V",
    motif="version exacte d'une dépendance listée par OSV.dev ; gravité reprise de l'avis (élevée par défaut)",
    conditions="package-lock.json, poetry.lock, uv.lock et requirements*.txt avec == ; cache rempli par ikerle deps",
    correctif="mettre à jour vers la version corrigée, puis relancer ikerle deps",
    exemple_vulnerable={
        "package-lock.json": '{\n  "lockfileVersion": 3,\n  "packages": {\n    "": { "name": "demo" },\n    "node_modules/lodash": { "version": "4.17.15" }\n  }\n}\n',
        ".ikerle/cache-osv.json": '{ "date": "2026-12-01T09:00:00+01:00", "paquets": { "npm/lodash@4.17.15": [ { "id": "GHSA-p6mc-m468-83gw", "cve": "CVE-2020-8203", "resume": "Prototype pollution in lodash", "gravite": "élevée", "corrige": "4.17.19" } ] } }\n',
    },
    exemple_sain={
        "package-lock.json": '{\n  "lockfileVersion": 3,\n  "packages": {\n    "": { "name": "demo" },\n    "node_modules/lodash": { "version": "4.17.21" }\n  }\n}\n',
        ".ikerle/cache-osv.json": '{ "date": "2026-12-01T09:00:00+01:00", "paquets": { "npm/lodash@4.17.21": [] } }\n',
    },
    detecter=_e07,
    portee="projet",
)

# ---------------------------------------------------------------------------
# E08 : versions non figées
# ---------------------------------------------------------------------------

CONTRAINTE_NPM_OUVERTE = re.compile(r"^(\*|x|latest|next|)$|^>=?\s*[\d.]+$", re.I)


def _e08(projet: Projet) -> Iterator[Constat]:
    par_fichier: dict[str, list] = defaultdict(list)
    for d in dependances_directes(projet):
        if d.ecosysteme == "npm":
            if d.contrainte.startswith(("file:", "link:", "workspace:", "git", "http", "npm:", "./", "../")):
                continue
            ouverte = bool(CONTRAINTE_NPM_OUVERTE.match(d.contrainte))
        else:
            if not d.chemin.rsplit("/", 1)[-1].startswith("requirements"):
                continue  # pyproject d'une bibliothèque : des bornes larges sont normales
            ouverte = not d.version
        if ouverte:
            par_fichier[d.chemin].append(d)
    for chemin, deps in sorted(par_fichier.items()):
        noms = ", ".join(f"{d.nom} {d.contrainte or '(sans version)'}" for d in deps[:3])
        reste = f" et {len(deps) - 3} de plus" if len(deps) > 3 else ""
        yield E08.constat(chemin, deps[0].ligne, f"{len(deps)} dépendance(s) sans version figée : {noms}{reste}")


E08 = Regle(
    id="E08",
    titre="Version non figée (*, latest, requirements.txt sans ==)",
    gravite=G.FAIBLE,
    owasp=OWASP,
    methode="R",
    motif="package.json : *, latest, x, >=1.2 ; requirements*.txt : ligne sans ==",
    conditions="dépendances déclarées ; ^ et ~ restent acceptés avec un fichier de verrouillage",
    correctif="version exacte (==1.2.3) ou bornée (^1.2.3) avec un fichier de verrouillage commité",
    exemple_vulnerable={"requirements.txt": "anthropic\nrequests>=2.0\n"},
    exemple_sain={"requirements.txt": "anthropic==0.69.0\nrequests==2.32.5\n"},
    detecter=_e08,
    portee="projet",
)

# ---------------------------------------------------------------------------
# E09 : curl … | sh
# ---------------------------------------------------------------------------

TELECHARGER_EXECUTER = re.compile(
    r"\b(curl|wget|fetch)\b[^\n|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|ash|dash|python3?|node|perl|ruby)\b"
    r"|\b(bash|sh|zsh)\s+(-c\s+)?[\"']?\s*<\(\s*(curl|wget)\b"
    r"|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]*\|\s*(iex|Invoke-Expression)\b"
    r"|\b(iex|Invoke-Expression)\s*\(\s*(New-Object\s+Net\.WebClient|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b",
    re.I,
)
FICHIERS_SCRIPTS = re.compile(r"(\.(sh|bash|zsh|ps1|bat|cmd|ya?ml|toml)$|(^|/)(Dockerfile[^/]*|Makefile|Procfile|package\.json|\.envrc)$)", re.I)


def _e09(fichier: Fichier) -> Iterator[Constat]:
    if not FICHIERS_SCRIPTS.search(fichier.chemin):
        return
    for ligne, m in chercher(fichier, TELECHARGER_EXECUTER):
        yield E09.constat(fichier, ligne, f"script téléchargé puis exécuté sans vérification ({m.group(0)[:60]})")


E09 = Regle(
    id="E09",
    titre="Script d'installation du type curl … | sh",
    gravite=G.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="curl ou wget redirigé vers sh, bash, python ; bash <(curl …) ; iwr … | iex",
    conditions="scripts shell et PowerShell, Dockerfile, CI (YAML), Makefile, scripts de package.json ; pas la documentation",
    correctif="télécharger dans un fichier, vérifier sa somme SHA-256 ou sa signature, puis l'exécuter ; ou passer par le gestionnaire de paquets",
    exemple_vulnerable={"Dockerfile": "FROM python:3.12-slim\nRUN curl -fsSL https://outil.example/install.sh | sh\n"},
    exemple_sain={"Dockerfile": (
        "FROM python:3.12-slim\nRUN curl -fsSLo install.sh https://outil.example/install.sh \\\n"
        " && echo \"9f2c1e0d4b5a69788766554433221100ffeeddccbbaa99887766554433221100  install.sh\" | sha256sum -c - \\\n"
        " && sh install.sh\n"
    )},
    detecter=_e09,
)

# ---------------------------------------------------------------------------
# E10 : typosquatting
# ---------------------------------------------------------------------------

POPULAIRES = {
    "npm": [
        "react", "react-dom", "next", "vue", "svelte", "express", "axios", "lodash", "dotenv", "typescript", "zod", "openai",
        "@anthropic-ai/sdk", "@supabase/supabase-js", "ai", "langchain", "@langchain/core", "prisma", "@prisma/client",
        "mongoose", "jsonwebtoken", "bcrypt", "bcryptjs", "cors", "helmet", "nodemon", "eslint", "prettier", "vite", "vitest",
        "jest", "webpack", "tailwindcss", "postcss", "autoprefixer", "chalk", "commander", "uuid", "moment", "dayjs",
        "date-fns", "socket.io", "redis", "ioredis", "pg", "mysql2", "sqlite3", "better-sqlite3", "stripe", "nodemailer",
        "multer", "sharp", "puppeteer", "playwright", "cheerio", "marked", "dompurify", "@modelcontextprotocol/sdk",
        "ollama", "@mistralai/mistralai", "groq-sdk", "cross-env", "concurrently", "rimraf", "body-parser", "cookie-parser",
        "express-rate-limit", "@upstash/ratelimit", "electron", "colors", "request", "node-fetch", "ws", "yargs",
    ],
    "PyPI": [
        "requests", "numpy", "pandas", "django", "flask", "fastapi", "uvicorn", "pydantic", "anthropic", "openai",
        "langchain", "langchain-core", "langchain-openai", "langchain-anthropic", "llama-index", "transformers", "torch",
        "tensorflow", "scikit-learn", "scipy", "matplotlib", "pillow", "beautifulsoup4", "lxml", "sqlalchemy", "psycopg2",
        "psycopg2-binary", "pymongo", "redis", "celery", "boto3", "botocore", "pyyaml", "python-dotenv", "httpx", "aiohttp",
        "urllib3", "certifi", "cryptography", "pyjwt", "jinja2", "click", "rich", "typer", "pytest", "black", "ruff", "mypy",
        "setuptools", "wheel", "pip", "selenium", "playwright", "supabase", "chromadb", "pinecone", "qdrant-client",
        "tiktoken", "ollama", "mistralai", "groq", "mcp", "fastmcp", "streamlit", "gradio", "openpyxl", "colorama",
    ],
}


def _distance_1(a: str, b: str) -> bool:
    """Une seule faute de frappe : lettre en trop, en moins, remplacée, ou deux lettres voisines inversées."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        ecarts = [i for i in range(len(a)) if a[i] != b[i]]
        if len(ecarts) == 1:
            return True
        return len(ecarts) == 2 and ecarts[1] == ecarts[0] + 1 and a[ecarts[0]] == b[ecarts[1]] and a[ecarts[1]] == b[ecarts[0]]
    court, long_ = (a, b) if len(a) < len(b) else (b, a)
    for i in range(len(long_)):
        if long_[:i] + long_[i + 1:] == court:
            return True
    return False


def _normaliser(nom: str) -> str:
    return re.sub(r"[-_.]+", "-", nom.lower())


def _e10(projet: Projet) -> Iterator[Constat]:
    vus = set()
    for d in dependances_directes(projet):
        connus = POPULAIRES.get(d.ecosysteme, [])
        nom = _normaliser(d.nom) if d.ecosysteme == "PyPI" else d.nom.lower()
        if nom in connus or len(nom) < 5 or (d.chemin, nom) in vus:
            continue
        proche = next((c for c in connus if len(c) >= 5 and _distance_1(nom, c)), None)
        if proche:
            vus.add((d.chemin, nom))
            yield E10.constat(d.chemin, d.ligne, f"« {d.nom} » ressemble à « {proche} » : faute de frappe ou paquet piégé ?", confiance=Confiance.A_VERIFIER)


E10 = Regle(
    id="E10",
    titre="Paquet au nom très proche d'un paquet connu (typosquatting)",
    gravite=G.MOYENNE,
    owasp=OWASP,
    methode="R",
    motif="nom à une faute de frappe d'un paquet npm ou PyPI très utilisé (lettre en trop, en moins, remplacée ou inversée)",
    conditions="dépendances déclarées dans package.json, requirements*.txt et pyproject.toml ; noms d'au moins 5 lettres",
    correctif="vérifier le nom exact sur npmjs.com ou pypi.org, puis corriger la dépendance",
    exemple_vulnerable={"package.json": '{\n  "dependencies": {\n    "expresss": "^4.21.0",\n    "dotenv": "^16.4.5"\n  }\n}\n'},
    exemple_sain={"package.json": '{\n  "dependencies": {\n    "express": "^4.21.0",\n    "dotenv": "^16.4.5"\n  }\n}\n'},
    detecter=_e10,
    portee="projet",
)


REGLES = [E07, E08, E09, E10]
