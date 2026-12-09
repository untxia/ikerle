"""Triage IA : masquage, cache, budget, repli, sur un faux Ollama local (aucun vrai modèle)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ikerle import faux_secrets
from ikerle.faux_ollama import FauxOllama
from ikerle.moteur import IKERLE
from ikerle.triage_ia import TriageIA, lire_json, masquer_texte

CONFIRME = json.dumps({"verdict": "confirme", "raison": "la valeur vient bien de l'utilisateur"})


class TestTriage(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp(prefix="ikerle-ia-"))

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_masquage_avant_envoi(self):
        valeurs = faux_secrets.generer()
        texte = faux_secrets.remplir('cle = "{{CLE_ANTHROPIC}}"\nWEBHOOK_SECRET = "{{SECRET_GENERIQUE}}"\n', valeurs)
        masque = masquer_texte(texte)
        for valeur in (valeurs["CLE_ANTHROPIC"], valeurs["SECRET_GENERIQUE"]):
            self.assertNotIn(valeur[8:], masque)
        self.assertIn("…", masque)
        self.assertEqual(masquer_texte('MODELE = "qwen3:8b"'), 'MODELE = "qwen3:8b"')

    def test_cache_et_secret_masque(self):
        cle = faux_secrets.remplir("{{CLE_ANTHROPIC}}")
        with FauxOllama(lambda m: CONFIRME) as faux:
            t = TriageIA(self.dossier, IKERLE, ollama_url=faux.url)
            v = t.juger("Ce cas est-il réel ?", f'client = Anthropic(api_key="{cle}")')
            self.assertEqual(v.verdict, "confirme")
            self.assertGreater(t.jetons, 0)
            t.enregistrer()
            self.assertNotIn(cle[10:], json.dumps(faux.recues))
            t2 = TriageIA(self.dossier, IKERLE, ollama_url=faux.url)
            v2 = t2.juger("Ce cas est-il réel ?", f'client = Anthropic(api_key="{cle}")')
            self.assertTrue(v2.depuis_cache)
            self.assertEqual((t2.jetons, len(faux.recues)), (0, 1))
        self.assertTrue((self.dossier / ".ikerle" / ".gitignore").is_file())

    def test_budget(self):
        with FauxOllama(lambda m: CONFIRME) as faux:
            t = TriageIA(self.dossier, IKERLE, ollama_url=faux.url, budget=50)
            self.assertIsNone(t.juger("Question ?", "x = 1\n" * 100))
            self.assertEqual((t.ecartes_budget, len(faux.recues)), (1, 0))
            self.assertIn("plafond de 50 tokens", t.message)

    def test_indisponible_sans_cle(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            t = TriageIA(self.dossier, IKERLE, ollama_url="http://127.0.0.1:9")
        self.assertFalse(t.disponible)
        self.assertIn("Ollama injoignable", t.message)
        self.assertIn("0 token", t.message)

    def test_reponse_illisible_et_json_entoure(self):
        self.assertEqual(lire_json('<think>…</think> voici {"verdict": "faux_positif", "raison": "x"} fin'),
                         {"verdict": "faux_positif", "raison": "x"})
        with FauxOllama(lambda m: "je ne sais pas") as faux:
            v = TriageIA(self.dossier, IKERLE, ollama_url=faux.url).juger("Q ?", "x = 1")
        self.assertEqual(v.verdict, "incertain")


if __name__ == "__main__":
    unittest.main()
