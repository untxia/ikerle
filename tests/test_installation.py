"""Plan d'installation commun (``ikerle/installation.py``) : rien sans validation, jamais d'écrasement."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from ikerle.installation import COMPLETER, Ajout, Plan


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.racine = Path(tempfile.mkdtemp(prefix="ikerle-install-"))

    def tearDown(self):
        shutil.rmtree(self.racine, ignore_errors=True)

    def plan(self):
        return Plan(self.racine, [
            Ajout(".outil.json", '{"type": "saas"}', "réglages"),
            Ajout(".github/workflows/tests.yml", "on: [push]\n", "intégration continue"),
            Ajout("CLAUDE.md", "## Outil\n- lancer outil verifie", "consignes", mode=COMPLETER, marque="## Outil", entete="# Projet"),
        ], remarques=["skill : commande à lancer soi-même"])

    def test_rien_n_est_ecrit_sans_appliquer(self):
        lignes = self.plan().lignes()
        self.assertEqual(list(self.racine.iterdir()), [])
        self.assertTrue(all(" à créer" in ligne for ligne in lignes[:3]))
        self.assertIn("~ skill", lignes[3])

    def test_appliquer_cree_et_n_ecrase_jamais(self):
        (self.racine / ".outil.json").write_text("mes réglages\n", encoding="utf-8")
        (self.racine / "CLAUDE.md").write_text("# Mon projet\nRègle maison", encoding="utf-8")
        plan = self.plan()
        self.assertEqual(plan.etat(plan.ajouts[0]), "existe déjà, laissé tel quel")
        self.assertEqual(sorted(plan.appliquer()), [".github/workflows/tests.yml", "CLAUDE.md"])
        self.assertEqual((self.racine / ".outil.json").read_text(encoding="utf-8"), "mes réglages\n")
        claude = (self.racine / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertTrue(claude.startswith("# Mon projet\nRègle maison\n\n## Outil"))
        self.assertEqual(self.plan().appliquer(), [], "relancé : la section n'est pas ajoutée deux fois")
        self.assertEqual((self.racine / "CLAUDE.md").read_text(encoding="utf-8"), claude)
        self.assertNotIn(b"\r\n", (self.racine / ".github/workflows/tests.yml").read_bytes())

    def test_section_dans_un_fichier_absent(self):
        plan = Plan(self.racine, [Ajout("CLAUDE.md", "## Outil", "consignes", mode=COMPLETER, marque="## Outil", entete="# Projet")])
        plan.appliquer()
        self.assertEqual((self.racine / "CLAUDE.md").read_text(encoding="utf-8"), "# Projet\n\n## Outil\n")

    def test_chemin_hors_du_projet_refuse(self):
        with self.assertRaises(ValueError):
            Plan(self.racine, [Ajout("../dehors.txt", "x", "test")]).appliquer()
        self.assertFalse((self.racine.parent / "dehors.txt").exists())


if __name__ == "__main__":
    unittest.main()
