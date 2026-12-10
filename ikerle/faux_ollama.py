"""Faux serveur Ollama local pour les tests et les démonstrations : aucun vrai modèle, 0 token réel.

Il répond à /api/tags et /api/chat ; ``repondre(messages)`` fabrique le texte de la réponse.
Chaque requête reçue est gardée dans ``recues`` pour vérifier, par exemple, que les secrets sont masqués.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from .triage_ia import MODELE_OLLAMA


class FauxOllama:
    def __init__(self, repondre: Callable[[list[dict]], str], modele: str = MODELE_OLLAMA):
        self.repondre = repondre
        self.modele = modele
        self.recues: list[dict] = []
        faux = self

        class Gestionnaire(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence
                pass

            def _json(self, donnees: dict) -> None:
                corps = json.dumps(donnees).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(corps)))
                self.end_headers()
                self.wfile.write(corps)

            def do_GET(self):
                self._json({"models": [{"name": faux.modele}]})

            def do_POST(self):
                # ikerle: ignore[D03] faux serveur Ollama des tests : lit la requête du client, pas une réponse de modèle
                corps = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
                faux.recues.append(corps)
                texte = faux.repondre(corps.get("messages", []))
                entree = sum(len(m.get("content", "")) for m in corps.get("messages", [])) // 4
                self._json({"message": {"role": "assistant", "content": texte}, "prompt_eval_count": entree, "eval_count": len(texte) // 4})

        self.serveur = ThreadingHTTPServer(("127.0.0.1", 0), Gestionnaire)
        self.url = f"http://127.0.0.1:{self.serveur.server_address[1]}"

    def __enter__(self) -> "FauxOllama":
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.serveur.shutdown()
        self.serveur.server_close()


def repondre_lot(verdict: str = "confirme", raison: str = "la valeur signalée atteint bien l'appel à risque",
                 correctif: str = "Appliquer le correctif de la règle et ajouter un test qui le vérifie.") -> Callable[[list[dict]], str]:
    """Réponse type au triage par lots : le même verdict pour chaque « Cas N : » de la requête."""
    def repondre(messages: list[dict]) -> str:
        contenu = messages[-1].get("content", "") if messages else ""
        numeros = sorted({int(n) for n in re.findall(r"^Cas (\d+) :", contenu, flags=re.MULTILINE)})
        return json.dumps({"cas": [{"n": n, "verdict": verdict, "raison": raison, "correctif": correctif} for n in numeros]},
                          ensure_ascii=False)
    return repondre
