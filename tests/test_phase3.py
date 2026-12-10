"""Phase 3 : triage IA par lots, cache par cas, plafond de tokens, et ``scan --ia`` (faux Ollama local, aucun vrai modèle)."""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ikerle import cli, faux_secrets
from ikerle.demo import ecrire_exemples
from ikerle.faux_ollama import FauxOllama, repondre_lot
from ikerle.modeles import Confiance
from ikerle.moteur import IKERLE, Reglages, scanner
from ikerle.regles import regles_actives
from ikerle.revue import extrait, trier
from ikerle.triage_ia import TAILLE_LOT, TriageIA


def projet_douteux(dossier: Path):
    """Le premier exemple vulnérable qui produit un constat « à vérifier », et son résultat."""
    valeurs = faux_secrets.generer()
    for regle in regles_actives():
        if regle.methode != "R+IA":
            continue
        cible = dossier / regle.id
        ecrire_exemples(cible, regle.exemple_vulnerable, valeurs)
        resultat = scanner(cible, reglages=Reglages())
        if any(c.confiance == Confiance.A_VERIFIER for c in resultat.ouverts):
            return cible, resultat
    raise AssertionError("aucun exemple R+IA ne produit de cas à vérifier")


class TestLots(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp(prefix="ikerle-p3-"))

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_huit_cas_par_requete_puis_cache(self):
        cas = [(f"Cas douteux numéro {i} ?", f"x_{i} = lire({i})") for i in range(20)]
        with FauxOllama(repondre_lot("faux_positif", correctif="")) as faux:
            t = TriageIA(self.dossier, IKERLE, ollama_url=faux.url)
            verdicts = t.juger_lot(cas)
            self.assertEqual(len(faux.recues), 3)
            self.assertTrue(all(r["messages"][-1]["content"].count("<extrait>") <= TAILLE_LOT for r in faux.recues))
            self.assertEqual({v.verdict for v in verdicts}, {"faux_positif"})
            self.assertEqual(t.appels, 20)
            t.enregistrer()
            t2 = TriageIA(self.dossier, IKERLE, ollama_url=faux.url)
            verdicts2 = t2.juger_lot(cas)
            self.assertEqual((t2.jetons, len(faux.recues), t2.depuis_cache), (0, 3, 20))
            self.assertTrue(all(v.depuis_cache for v in verdicts2))

    def test_cas_sans_reponse_non_mis_en_cache(self):
        def partiel(messages):
            return json.dumps({"cas": [{"n": 1, "verdict": "confirme", "raison": "réel", "correctif": "valider l'entrée"}]})
        with FauxOllama(partiel) as faux:
            t = TriageIA(self.dossier, IKERLE, ollama_url=faux.url)
            v = t.juger_lot([("A ?", "a = 1"), ("B ?", "b = 2")])
            self.assertEqual(v[0].correctif, "valider l'entrée")
            self.assertIsNone(v[1])
            v2 = t.juger_lot([("A ?", "a = 1"), ("B ?", "b = 2")])
            self.assertTrue(v2[0].depuis_cache)
            self.assertEqual(len(faux.recues), 2)  # B est redemandé, A non

    def test_plafond_arret_net(self):
        cas = [(f"Question {i} ?", "y = 1\n" * 40) for i in range(30)]
        with FauxOllama(repondre_lot()) as faux:
            t = TriageIA(self.dossier, IKERLE, ollama_url=faux.url, budget=1500)
            t.juger_lot(cas)
            self.assertLessEqual(t.jetons, 1500)
            self.assertGreater(t.ecartes_budget, 0)
            self.assertEqual(t.appels + t.ecartes_budget, 30)
            self.assertIn("plafond de 1500 tokens", t.message)

    def test_secrets_masques_dans_le_lot(self):
        cle = faux_secrets.remplir("{{CLE_ANTHROPIC}}")
        with FauxOllama(repondre_lot()) as faux:
            TriageIA(self.dossier, IKERLE, ollama_url=faux.url).juger_lot([("Réel ?", f'api_key = "{cle}"')])
            self.assertNotIn(cle[10:], json.dumps(faux.recues))


class TestRevue(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp(prefix="ikerle-p3-"))

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_extrait_de_dix_lignes(self):
        (self.dossier / "a.py").write_text("".join(f"ligne {n}\n" for n in range(1, 31)), encoding="utf-8")
        from ikerle.moteur import Resultat
        from ikerle.modeles import Constat, Gravite
        r = Resultat(self.dossier, [], 1, [], 0.0, "")
        texte = extrait(r, Constat("C01", Gravite.ELEVEE, "a.py", 15, "m", "c"))
        self.assertEqual(len(texte.splitlines()), 10)
        self.assertIn("ligne 15", texte)

    def test_confirme_puis_ecarte(self):
        cible, resultat = projet_douteux(self.dossier)
        douteux = [c for c in resultat.ouverts if c.confiance == Confiance.A_VERIFIER]
        with FauxOllama(repondre_lot("confirme", correctif="Filtrer la valeur avant l'appel.")) as faux:
            trier(resultat, "ollama", 20000, ollama_url=faux.url)
        self.assertTrue(all(c.confiance == Confiance.CONFIRMEE for c in douteux))
        self.assertEqual(douteux[0].correctif, "Filtrer la valeur avant l'appel.")
        self.assertGreater(resultat.tokens, 0)
        self.assertTrue(any(a.startswith("revue IA Ollama") for a in resultat.avertissements))

        _, autre = projet_douteux(self.dossier / "bis")
        avant = autre.score
        with FauxOllama(repondre_lot("faux_positif", correctif="")) as faux:
            trier(autre, "ollama", 20000, ollama_url=faux.url)
        self.assertGreater(autre.score, avant)
        self.assertFalse(any(c.confiance == Confiance.A_VERIFIER for c in autre.ouverts))

    def test_sans_ecriture_ne_cree_rien(self):
        cible, resultat = projet_douteux(self.dossier)
        with FauxOllama(repondre_lot()) as faux:
            trier(resultat, "ollama", 20000, ollama_url=faux.url, enregistrer=False)
        self.assertFalse((cible / ".ikerle").exists())

    def test_scan_ia_sans_fournisseur(self):
        cible, _ = projet_douteux(self.dossier)
        sortie = io.StringIO()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "", "OLLAMA_HOST": "http://127.0.0.1:9"}), redirect_stdout(sortie):
            code = cli.main(["scan", str(cible), "--ia", "ollama", "--sans-ecriture"])
        self.assertIn(code, (0, 1))
        self.assertIn("revue IA non faite", sortie.getvalue())
        self.assertFalse((cible / ".ikerle").exists())


if __name__ == "__main__":
    unittest.main()


class TestCacheAbime(unittest.TestCase):
    def test_entrees_invalides_ecartees(self):
        dossier = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dossier)
        cache = dossier / IKERLE.dossier / "cache-ia.json"
        cache.parent.mkdir(parents=True)
        cache.write_text(json.dumps({
            "bon": {"verdict": "confirme", "raison": "eval sur une entrée"},
            "texte": {"texte": "réponse gardée"},
            "inconnu": {"verdict": "tout_va_bien", "raison": "forgé"},
            "sans_raison": {"verdict": "confirme"},
            "pas_un_objet": ["confirme"],
        }), encoding="utf-8")
        with FauxOllama(repondre_lot("faux_positif")) as faux:
            t = TriageIA(dossier, IKERLE, ollama_url=faux.url)
        self.assertEqual(sorted(t._cache), ["bon", "texte"])

    def test_cache_qui_n_est_pas_un_objet(self):
        dossier = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dossier)
        cache = dossier / IKERLE.dossier / "cache-ia.json"
        cache.parent.mkdir(parents=True)
        cache.write_text("[1, 2]", encoding="utf-8")
        with FauxOllama(repondre_lot("faux_positif")) as faux:
            t = TriageIA(dossier, IKERLE, ollama_url=faux.url)
        self.assertEqual(t._cache, {})
