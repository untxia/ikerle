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
CONSIGNE_LOT = (Path(__file__).parent / "prompts" / "triage-lot.md").read_text(encoding="utf-8").strip()
TAILLE_LOT = 8  # cas regroupés par requête
SORTIE_PAR_CAS = 70  # tokens de réponse prévus par cas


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
    correctif: str = ""  # correctif court proposé par le modèle (triage par lots)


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
                        # ikerle: ignore[D03] champs vérifiés par l'appelant : verdict hors de VERDICTS ramené à « incertain »
                        valeur = json.loads(texte[debut:i + 1])  # sendo: ignore[S11] verdict hors de VERDICTS ramené à « incertain » dans juger
                    except json.JSONDecodeError:
                        break
                    return valeur if isinstance(valeur, dict) else None
        debut = texte.find("{", debut + 1)
    return None


def _entree_valide(v: object) -> bool:
    """Entrée du cache utilisable : un verdict connu avec sa raison, ou un texte."""
    if not isinstance(v, dict):
        return False
    if "verdict" in v:
        return v["verdict"] in VERDICTS and isinstance(v.get("raison"), str)
    return isinstance(v.get("texte"), str)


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
        self._chemin_cache = self.racine / profil.dossier / "cache-ia.json"  # rien n'est créé avant enregistrer()
        try:
            # ikerle: ignore[D03] cache local, entrées filtrées une à une par _entree_valide
            brut = json.loads(self._chemin_cache.read_text(encoding="utf-8"))  # sendo: ignore[S11] cache local, entrées filtrées par _entree_valide
        except (OSError, ValueError):
            brut = {}
        self._cache: dict = {k: v for k, v in brut.items() if _entree_valide(v)} if isinstance(brut, dict) else {}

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

    def juger_lot(self, cas: list[tuple[str, str]]) -> list[Optional[Verdict]]:
        """Verdicts de plusieurs cas, regroupés par ``TAILLE_LOT`` dans une même requête.

        Chaque cas garde sa propre entrée de cache : un cas déjà jugé n'est jamais renvoyé, quel que soit le lot.
        """
        verdicts: list[Optional[Verdict]] = [None] * len(cas)
        if not self.fournisseur:
            return verdicts
        contenus = [f"{masquer_texte(q)}\n<extrait>\n{masquer_texte(e)}\n</extrait>" for q, e in cas]
        cles = [self._cle(CONSIGNE_LOT + c) for c in contenus]
        a_juger = []
        for i, cle in enumerate(cles):
            if cle in self._cache:
                v = self._cache[cle]
                self.depuis_cache += 1
                verdicts[i] = Verdict(v["verdict"], v["raison"], 0, v.get("modele", self.fournisseur.modele), True, v.get("correctif", ""))
            else:
                a_juger.append(i)
        for debut in range(0, len(a_juger), TAILLE_LOT):
            lot = a_juger[debut: debut + TAILLE_LOT]
            message = "\n\n".join(f"Cas {n} :\n{contenus[i]}" for n, i in enumerate(lot, 1))
            max_sortie = SORTIE_PAR_CAS * len(lot) + 40
            estimation = (len(CONSIGNE_LOT) + len(message)) // 4 + max_sortie
            if self.jetons + estimation > self.budget:
                self.ecartes_budget += len(a_juger) - debut
                break
            try:
                texte, jetons = self.fournisseur.appeler(CONSIGNE_LOT, message, max_sortie)
            except (OSError, ValueError, urllib.error.URLError) as e:
                self.erreurs.append(f"{type(e).__name__}: {e}"[:120])
                continue
            self.jetons += jetons or estimation
            reponses = (lire_json(texte) or {}).get("cas")
            par_numero = {}
            for r in reponses if isinstance(reponses, list) else []:
                if isinstance(r, dict) and str(r.get("n", "")).isdigit():
                    par_numero[int(r["n"])] = r
            for n, i in enumerate(lot, 1):
                r = par_numero.get(n)
                if r is None:
                    continue  # pas de réponse pour ce cas : il reste « à vérifier », rien n'est mis en cache
                self.appels += 1
                verdict = str(r.get("verdict", "")).strip().lower().replace("-", "_").replace(" ", "_")
                verdict = {"confirmé": "confirme", "faux_positifs": "faux_positif"}.get(verdict, verdict)
                verdict = verdict if verdict in VERDICTS else "incertain"
                raison = str(r.get("raison", "")).strip()[:300] or "réponse du modèle sans raison lisible"
                correctif = " ".join(str(r.get("correctif", "")).split()[:25])
                self._cache[cles[i]] = {"verdict": verdict, "raison": raison, "correctif": correctif,
                                        "modele": self.fournisseur.modele, "date": time.strftime("%Y-%m-%d")}
                verdicts[i] = Verdict(verdict, raison, (jetons or estimation) // len(lot), self.fournisseur.modele, False, correctif)
        return verdicts

    def demander(self, systeme: str, contenu: str, max_sortie: int = 800) -> Optional[str]:
        """Réponse brute à une demande libre (ex. rédiger une règle de veille), avec cache et plafond de tokens."""
        if not self.fournisseur:
            return None
        contenu = masquer_texte(contenu)
        cle = self._cle(systeme + contenu)
        if cle in self._cache:
            self.depuis_cache += 1
            return self._cache[cle].get("texte", "")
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
        self._cache[cle] = {"texte": texte, "modele": self.fournisseur.modele, "date": time.strftime("%Y-%m-%d")}
        return texte

    def enregistrer(self) -> None:
        dossier_etat(self.racine, self.profil)
        self._chemin_cache.write_text(json.dumps(self._cache, ensure_ascii=False, indent=1), encoding="utf-8")
