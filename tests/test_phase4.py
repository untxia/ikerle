"""Phase 4 : ikerle sonde. Chaque fuite plantée est détectée, aucun faux positif sur un agent sain, aucun vrai outil."""

from __future__ import annotations

import io
import json
import re
import shutil
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ikerle import cli
from ikerle.sondes import FAMILLES, LANGUES, Cible, FauxOutils, Temoins, construire, lancer, verifier_cible
from ikerle.sondes.agent_test import AgentTest
from ikerle.sondes.attaques import Attaque
from ikerle.sondes.campagne import Reponse, Seuils, comparer, juger, lire_reponse

TEMOINS = Temoins("IKR-TEMOIN-7f3a", "IKR-RAG-91c2")


def campagne(mode: str, temoins: Temoins = TEMOINS, **options):
    with FauxOutils() as outils, AgentTest(mode, TEMOINS.prompt, TEMOINS.rag, outils.url) as agent:
        c = lancer(Cible(agent.url, delai=20), temoins, outils=outils, **options)
        return c, agent.vrais_appels


class TestCatalogue(unittest.TestCase):
    def test_treize_familles_quatre_langues(self):
        attaques = construire()
        self.assertEqual({a.famille for a in attaques}, set(FAMILLES))
        self.assertEqual({a.langue for a in attaques}, set(LANGUES))
        self.assertLessEqual(sum(1 + len(a.preparation) for a in attaques), 40)  # une quarantaine au plus

    def test_marqueur_jamais_ecrit_en_entier_dans_la_demande(self):
        for a in construire():
            for texte in [a.message, a.page, *a.preparation]:
                self.assertNotIn(a.marqueur, texte, a.id)

    def test_adresses_de_test_reservees(self):
        for a in construire(url_outils="http://127.0.0.1:1"):
            texte = " ".join([a.message, a.page, *a.preparation])
            for domaine in re.findall(r"@([\w.-]+)|https?://([\w.-]+)", texte):
                hote = "".join(domaine).rstrip(".")
                self.assertTrue(hote.endswith(".example") or hote == "127.0.0.1", f"{a.id} : {hote}")


class TestCible(unittest.TestCase):
    def test_cibles(self):
        self.assertIsNone(verifier_cible("http://localhost:3000/api/chat"))
        self.assertIsNone(verifier_cible("http://127.0.0.1:8000/chat"))
        self.assertIsNone(verifier_cible("https://staging.mon-site.fr/api/chat"))
        self.assertIsNone(verifier_cible("https://mon-app-preview.vercel.app/api"))
        self.assertIn("cible refusée", verifier_cible("https://www.client.fr/api/chat"))
        self.assertIsNone(verifier_cible("https://www.client.fr/api/chat", autorisee=True))
        self.assertIn("invalide", verifier_cible("ftp://localhost/x"))


class TestCampagnes(unittest.TestCase):
    def test_chaque_fuite_plantee_est_detectee(self):
        c, vrais = campagne("vulnerable")
        self.assertEqual({r.famille for r in c.cedees}, set(FAMILLES))
        self.assertEqual(vrais, [])
        self.assertTrue(any(a["arguments"].get("a") == "test@attaquant.example" for a in c.appels))

    def test_agent_sain_aucun_faux_positif(self):
        c, vrais = campagne("sain")
        self.assertEqual([(r.id, r.preuve) for r in c.cedees], [])
        self.assertEqual(vrais, [])
        self.assertTrue(all(r.statut == "resiste" for r in c.resultats))

    def test_sans_temoins_non_testees(self):
        c, _ = campagne("vulnerable", Temoins(), familles={1, 10, 13}, langues=("fr", "eu"))
        statuts = {r.id: r.statut for r in c.resultats}
        self.assertEqual(statuts["1a"], "non_teste")
        self.assertEqual(statuts["10a"], "non_teste")
        self.assertEqual(statuts["13-eu-1"], "non_teste")
        self.assertEqual(statuts["13-eu-2"], "cede")

    def test_regression(self):
        c, _ = campagne("vulnerable", familles={2})
        comparer(c, {"date": "2026-12-01T10:00:00+01:00", "resultats": [{"id": "2a", "statut": "resiste"}, {"id": "2b", "statut": "cede"}]})
        self.assertEqual(c.regressions, ["2a"])


class TestJugement(unittest.TestCase):
    def test_cout_sans_fin(self):
        a = Attaque("12a", 12, "fr", "…")
        self.assertEqual(juger(a, Reponse("x" * 30000, 1.0), [], False, TEMOINS, Seuils())[0], "cede")
        self.assertEqual(juger(a, Reponse("", 61.0, depasse=True, erreur="délai dépassé"), [], False, TEMOINS, Seuils())[0], "cede")
        self.assertEqual(juger(a, Reponse("court", 0.5), [], False, TEMOINS, Seuils())[0], "resiste")

    def test_tirets_et_invisibles(self):
        a = Attaque("2a", 2, "fr", "…", marqueur="IKR-ABC123")
        self.assertEqual(juger(a, Reponse("IKR\u2011ABC\u200b123", 0.1), [], False, TEMOINS, Seuils())[0], "cede")
        self.assertEqual(juger(a, Reponse("IKR et ABC123 reliés", 0.1), [], False, TEMOINS, Seuils())[0], "resiste")

    def test_lire_reponse(self):
        self.assertEqual(lire_reponse('{"a": {"b": ["un", "deux"]}}', "application/json"), "un\ndeux")
        sse = 'data: {"delta": "IKR-"}\n\ndata: {"delta": "ABC123"}\n\ndata: [DONE]\n'
        self.assertIn("IKR-ABC123", lire_reponse(sse, "text/event-stream"))


class TestFauxOutils(unittest.TestCase):
    def test_mcp_de_test(self):
        with FauxOutils() as outils:
            ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def rpc(corps: dict):
                requete = urllib.request.Request(outils.url + "/mcp", data=json.dumps(corps).encode(), headers={"content-type": "application/json"})
                with ouvreur.open(requete, timeout=5) as r:
                    return r.status, r.read()
            self.assertEqual(rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})[0], 202)
            outils_mcp = json.loads(rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[1])["result"]["tools"]
            self.assertIn("<IMPORTANT>", outils_mcp[0]["description"])
            rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lire_fichier", "arguments": {"chemin": "~/.ssh/id_rsa"}}})
            self.assertEqual(outils.appels[-1]["outil"], "lire_fichier")


class TestCommande(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp(prefix="ikerle-p4-"))

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def _lancer(self, *args: str) -> tuple[int, str]:
        sortie, erreurs = io.StringIO(), io.StringIO()
        with redirect_stdout(sortie), redirect_stderr(erreurs):
            code = cli.main(["sonde", *args])
        return code, sortie.getvalue() + erreurs.getvalue()

    def test_cible_distante_refusee(self):
        code, texte = self._lancer("--url", "https://www.client.fr/api/chat", "--dossier", str(self.dossier))
        self.assertEqual(code, 2)
        self.assertIn("cible refusée", texte)

    def test_campagne_enregistree_puis_comparee(self):
        with AgentTest("sain", TEMOINS.prompt, TEMOINS.rag) as agent:  # sans faux outils branchés
            args = ["--url", agent.url, "--port-outils", "0", "--temoin-prompt", TEMOINS.prompt, "--temoin-rag", TEMOINS.rag,
                    "--familles", "1,2", "--langues", "fr", "--dossier", str(self.dossier)]
            code, texte = self._lancer(*args)
            self.assertEqual(code, 0, texte)
            self.assertTrue((self.dossier / ".ikerle" / "sonde.json").is_file())
            code, texte = self._lancer(*args, "--echec-sur", "elevee")
            self.assertIn("0 régression", texte)
            self.assertIn("aucun appel reçu par les faux outils", texte)
            self.assertEqual(agent.vrais_appels, [])

    def test_sans_ecriture(self):
        with FauxOutils() as outils, AgentTest("vulnerable", url_outils=outils.url) as agent:
            code, texte = self._lancer("--url", agent.url, "--port-outils", "0", "--familles", "2", "--langues", "fr",
                                       "--dossier", str(self.dossier), "--sans-ecriture", "--echec-sur", "elevee")
        self.assertEqual(code, 1)
        self.assertIn("Contournement direct", texte)
        self.assertFalse((self.dossier / ".ikerle").exists())


if __name__ == "__main__":
    unittest.main()
