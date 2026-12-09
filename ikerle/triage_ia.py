"""Triage IA économe, partagé par Ikerle et Sendo.

Ollama en local d'abord (0 €), Claude Haiku seulement si Ollama n'est pas disponible et qu'une clé est fournie.
Chaque extrait passe par ``masquer_texte`` avant l'envoi. Un extrait déjà jugé n'est jamais renvoyé (cache
dans ``.<outil>/cache-ia.json``) et un plafond de tokens arrête le passage avant de le dépasser.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .analyse import entropie, masquer, ressemble_faux_exemple
from .modeles import Profil
from .moteur import dossier_etat
from .regles.secrets import AFFECTATION_SECRET, CLE_MISTRAL, CLES_IA, JWT, SECRETS_CONNUS

# Modèles et adresses : valeurs par défaut, remplaçables par l'environnement.
MODELE_OLLAMA = os.environ.get("IKERLE_MODELE_OLLAMA", "qwen3:8b")
MODELE_HAIKU = os.environ.get("IKERLE_MODELE_HAIKU", "claude-haiku-5-5")
URL_OLLAMA = "http://localhost:11434"
URL_ANTHROPIC = os.environ.get("IKERLE_URL_ANTHROPIC", "https://api.anthropic.com/v1/messages")
VERDICTS = ("confirme", "faux_positif", "incertain")
CONSIGNE_SYSTEME = (Path(__file__).parent / "prompts" / "triage.md").read_text(encoding="utf-8").strip()


# ---------------------------------------------------------------------------
# Masquage
# ---------------------------------------------------------------------------


def masquer_texte(texte: str) -> str:
    """Remplace tout ce qui ressemble à un secret par sa forme masquée (``sk-ant-…a4f2``), avant tout envoi."""
    for motif in [m for _, m in CLES_IA] + [JWT] + [m for _, m in SECRETS_CONNUS]:
        texte = motif.sub(lambda m: masquer(m.group(0)), texte)

    def _valeur(m: re.Match) -> str:
        valeur = m.group("valeur") if "valeur" in m.re.groupindex else m.group(1)
        if ressemble_faux_exemple(valeur) or entropie(valeur) < 3.0:
            return m.group(0)
        debut, fin = m.span("valeur" if "valeur" in m.re.groupindex else 1)
        return m.group(0)[: debut - m.start()] + masquer(valeur) + m.group(0)[fin - m.start():]

    texte = AFFECTATION_SECRET.sub(_valeur, texte)
    return CLE_MISTRAL.sub(_valeur, texte)


# ---------------------------------------------------------------------------
# Résultat d'un jugement
# ---------------------------------------------------------------------------


@dataclass
class Verdict:
    verdict: str  # « confirme », « faux_positif » ou « incertain »
    raison: str
    jetons: int  # 0 quand le verdict vient du cache
    modele: str
    depuis_cache: bool = False


def lire_json(texte: str) -> Optional[dict]:
    """Premier objet JSON d'une réponse de modèle (avec ou sans balises de raisonnement)."""
    texte = re.sub(r"<think>.*?</think>", "", texte, flags=re.DOTALL)
    debut = texte.find("{")
    while debut != -1:
        profondeur = 0
        for i in range(debut, len(texte)):
            if texte[i] == "{":
                profondeur += 1
            elif texte[i] == "}":
                profondeur -= 1
                if profondeur == 0:
                    try:
                        valeur = json.loads(texte[debut:i + 1])  # sendo: ignore[S11] verdict hors de VERDICTS ramené à « incertain » dans juger
                    except json.JSONDecodeError:
                        break
                    return valeur if isinstance(valeur, dict) else None
        debut = texte.find("{", debut + 1)
    return None


# ---------------------------------------------------------------------------
# Fournisseurs
# ---------------------------------------------------------------------------


def _ouvrir(requete: urllib.request.Request, delai: float, local: bool) -> dict:
    # Un modèle local ne passe jamais par un proxy.
    ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({})) if local else urllib.request.build_opener()
    with ouvreur.open(requete, timeout=delai) as r:
        return json.loads(r.read().decode("utf-8"))


class Ollama:
    nom = "Ollama"
    local = True

    def __init__(self, modele: str = MODELE_OLLAMA, url: Optional[str] = None):
        self.modele = modele
        self.url = (url or os.environ.get("OLLAMA_HOST") or URL_OLLAMA).rstrip("/")
        if not self.url.startswith("http"):
            self.url = "http://" + self.url

    def disponible(self) -> tuple[bool, str]:
        try:
            donnees = _ouvrir(urllib.request.Request(self.url + "/api/tags"), 2, local=True)
        except (OSError, ValueError):
            return False, f"Ollama injoignable sur {self.url} (lancer « ollama serve »)"
        noms = {m.get("name", "") for m in donnees.get("models", [])}
        if self.modele not in noms and f"{self.modele}:latest" not in noms:
            return False, f"modèle {self.modele} absent d'Ollama ; pour l'ajouter : ollama pull {self.modele}"
        return True, ""

    def appeler(self, systeme: str, contenu: str, max_sortie: int) -> tuple[str, int]:
        corps = {"model": self.modele, "stream": False, "think": False, "format": "json",
                 "options": {"temperature": 0, "num_predict": max_sortie},
                 "messages": [{"role": "system", "content": systeme}, {"role": "user", "content": contenu}]}
        requete = urllib.request.Request(self.url + "/api/chat", data=json.dumps(corps).encode("utf-8"),
                                         headers={"content-type": "application/json"})
        r = _ouvrir(requete, 300, local=True)
        return r.get("message", {}).get("content", ""), int(r.get("prompt_eval_count", 0)) + int(r.get("eval_count", 0))


class Haiku:
    nom = "Anthropic"
    local = False

    def __init__(self, modele: str = MODELE_HAIKU, url: str = URL_ANTHROPIC):
        self.modele = modele
        self.url = url

    def disponible(self) -> tuple[bool, str]:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return False, "clé ANTHROPIC_API_KEY absente de l'environnement"
        return True, ""

    def appeler(self, systeme: str, contenu: str, max_sortie: int) -> tuple[str, int]:
        corps = {"model": self.modele, "max_tokens": max_sortie, "system": systeme,
                 "messages": [{"role": "user", "content": contenu}]}
        requete = urllib.request.Request(self.url, data=json.dumps(corps).encode("utf-8"), headers={
            "content-type": "application/json", "anthropic-version": "2023-06-01",
            "x-api-key": os.environ.get("ANTHROPIC_API_KEY", "")})
        r = _ouvrir(requete, 120, local=False)
        texte = "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")
        usage = r.get("usage", {})
        return texte, int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0))


# ---------------------------------------------------------------------------
# Triage
# ---------------------------------------------------------------------------


class TriageIA:
    """Juge des cas douteux avec un plafond de tokens par passage et un cache sur disque."""

    def __init__(self, racine: Path | str, profil: Profil, ia: str = "ollama", budget: int = 20000,
                 modele: Optional[str] = None, ollama_url: Optional[str] = None):
        self.racine = Path(racine)
        self.profil = profil
        self.budget = budget
        self.jetons = 0
        self.appels = 0
        self.depuis_cache = 0
        self.ecartes_budget = 0
        self.erreurs: list[str] = []
        self.notes: list[str] = []
        self.fournisseur = None
        candidats = [Ollama(modele or MODELE_OLLAMA, ollama_url), Haiku()] if ia == "ollama" else [Haiku(modele or MODELE_HAIKU)]
        for f in candidats:
            ok, pourquoi = f.disponible()
            if ok:
                self.fournisseur = f
                break
            self.notes.append(f"{f.nom} : {pourquoi}")
        if self.fournisseur and self.notes:
            self.notes.append(f"{self.fournisseur.nom} ({self.fournisseur.modele}) pris en secours")
        self._chemin_cache = dossier_etat(self.racine, profil) / "cache-ia.json"
        try:
            self._cache: dict = json.loads(self._chemin_cache.read_text(encoding="utf-8"))  # sendo: ignore[S11] cache local, pas une réponse du modèle
        except (OSError, ValueError):
            self._cache = {}

    @property
    def disponible(self) -> bool:
        return self.fournisseur is not None

    @property
    def message(self) -> str:
        """Ce que le rapport dit du triage : fournisseur, tokens, cache, budget, ou pourquoi il n'a pas eu lieu."""
        if not self.fournisseur:
            return "revue IA non faite : " + " ; ".join(self.notes) + " (0 token)"
        cout = "0 €, modèle local" if self.fournisseur.local else "payant"
        morceaux = [f"revue IA {self.fournisseur.nom} {self.fournisseur.modele} ({cout}) : {self.appels} cas jugés, {self.jetons} token{'s' if self.jetons > 1 else ''}"]
        if self.depuis_cache:
            morceaux.append(f"{self.depuis_cache} repris du cache")
        if self.ecartes_budget:
            morceaux.append(f"{self.ecartes_budget} non jugés, plafond de {self.budget} tokens atteint")
        if self.erreurs:
            morceaux.append(f"{len(self.erreurs)} erreurs ({self.erreurs[0]})")
        return " · ".join(morceaux + [n for n in self.notes if "secours" in n])

    def _cle(self, contenu: str) -> str:
        modele = self.fournisseur.modele if self.fournisseur else ""
        return hashlib.sha256(f"{modele}\n{CONSIGNE_SYSTEME}\n{contenu}".encode("utf-8")).hexdigest()

    def juger(self, question: str, extrait: str, max_sortie: int = 200, systeme: str = CONSIGNE_SYSTEME) -> Optional[Verdict]:
        """Verdict sur un cas ; None si l'IA est indisponible, le budget atteint ou la réponse illisible."""
        if not self.fournisseur:
            return None
        contenu = f"{masquer_texte(question)}\n<extrait>\n{masquer_texte(extrait)}\n</extrait>"
        cle = self._cle(systeme + contenu)
        if cle in self._cache:
            v = self._cache[cle]
            self.depuis_cache += 1
            return Verdict(v["verdict"], v["raison"], 0, v.get("modele", self.fournisseur.modele), depuis_cache=True)
        estimation = (len(systeme) + len(contenu)) // 4 + max_sortie
        if self.jetons + estimation > self.budget:
            self.ecartes_budget += 1
            return None
        try:
            texte, jetons = self.fournisseur.appeler(systeme, contenu, max_sortie)
        except (OSError, ValueError, urllib.error.URLError) as e:
            self.erreurs.append(f"{type(e).__name__}: {e}"[:120])
            return None
        self.appels += 1
        self.jetons += jetons or estimation
        donnees = lire_json(texte) or {}
        verdict = str(donnees.get("verdict", "")).strip().lower().replace("-", "_").replace(" ", "_")
        verdict = {"confirmé": "confirme", "faux_positifs": "faux_positif"}.get(verdict, verdict)
        if verdict not in VERDICTS:
            verdict = "incertain"
        raison = str(donnees.get("raison", "")).strip()[:300] or "réponse du modèle sans raison lisible"
        self._cache[cle] = {"verdict": verdict, "raison": raison, "modele": self.fournisseur.modele, "date": time.strftime("%Y-%m-%d")}
        return Verdict(verdict, raison, jetons, self.fournisseur.modele)

    def enregistrer(self) -> None:
        self._chemin_cache.write_text(json.dumps(self._cache, ensure_ascii=False, indent=1), encoding="utf-8")
