"""Moteur, alertes ignorées, score, rapports et commandes."""

from __future__ import annotations

import datetime as dt
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ikerle import cli, faux_secrets, rapport
from ikerle.analyse import masquer
from ikerle.moteur import Reglages, scanner

CODE_EVAL = 'import anthropic\nclient = anthropic.Anthropic()\nrep = client.messages.create(model="claude-haiku-4-5", max_tokens=100, messages=[])\nresultat = eval(rep.content[0].text){}\n'


class Base(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp(prefix="ikerle-test-"))

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def ecrire(self, relatif, contenu):
        chemin = self.dossier / relatif
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(contenu, encoding="utf-8")
        return chemin

    def lancer(self, *args):
        sortie, erreurs = io.StringIO(), io.StringIO()
        with redirect_stdout(sortie), redirect_stderr(erreurs):
            code = cli.main(list(args))
        return code, sortie.getvalue(), erreurs.getvalue()


class TestScore(Base):
    def test_projet_vide(self):
        res = scanner(self.dossier, reglages=Reglages())
        self.assertEqual(res.score, 100)
        self.assertEqual(res.ouverts, [])

    def test_points_retires(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        res = scanner(self.dossier, reglages=Reglages())
        ids = {c.regle for c in res.ouverts}
        self.assertIn("C02", ids)
        self.assertEqual(res.score, max(0, 100 - sum(c.gravite.points for c in res.ouverts)))

    def test_score_minimum_zero(self):
        for i in range(6):
            self.ecrire(f"agent{i}.py", CODE_EVAL.format(""))
        self.assertEqual(scanner(self.dossier, reglages=Reglages()).score, 0)


class TestIgnorer(Base):
    def test_ignore_en_ligne_avec_raison(self):
        self.ecrire("agent.py", CODE_EVAL.format("  # ikerle: ignore[C02] bac à sable isolé, sortie jamais exécutée en prod"))
        res = scanner(self.dossier, reglages=Reglages())
        c02 = [c for c in res.constats if c.regle == "C02"]
        self.assertTrue(c02 and all(c.ignore for c in c02))
        self.assertIn("bac à sable", c02[0].raison_ignore)
        self.assertFalse(any(c.regle == "C02" for c in res.ouverts))

    def test_ignore_sans_raison_refuse(self):
        self.ecrire("agent.py", CODE_EVAL.format("  # ikerle: ignore[C02]"))
        res = scanner(self.dossier, reglages=Reglages())
        c02 = [c for c in res.ouverts if c.regle == "C02"]
        self.assertTrue(c02)
        self.assertIn("raison manquante", c02[0].message)

    def test_ignore_reglages_avec_expiration(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        demain = (dt.date.today() + dt.timedelta(days=1)).isoformat()
        hier = (dt.date.today() - dt.timedelta(days=1)).isoformat()
        actif = Reglages(ignorer=[{"regle": "C02", "fichier": "agent.py", "raison": "test", "expire": demain}])
        expire = Reglages(ignorer=[{"regle": "C02", "fichier": "agent.py", "raison": "test", "expire": hier}])
        sans_date = Reglages(ignorer=[{"regle": "C02", "fichier": "agent.py", "raison": "test"}])
        self.assertFalse(any(c.regle == "C02" for c in scanner(self.dossier, reglages=actif).ouverts))
        ouverts = [c for c in scanner(self.dossier, reglages=expire).ouverts if c.regle == "C02"]
        self.assertTrue(ouverts and "expiré" in ouverts[0].message)
        ouverts = [c for c in scanner(self.dossier, reglages=sans_date).ouverts if c.regle == "C02"]
        self.assertTrue(ouverts and "obligatoires" in ouverts[0].message)

    def test_exclusion_dossier(self):
        self.ecrire("exemples/agent.py", CODE_EVAL.format(""))
        res = scanner(self.dossier, reglages=Reglages(exclure=["exemples/"]))
        self.assertEqual(res.nb_fichiers, 0)


class TestSecretsMasques(Base):
    def test_aucun_secret_en_clair_dans_les_rapports(self):
        valeurs = faux_secrets.generer()
        self.ecrire("agent.py", faux_secrets.remplir('import anthropic\nc = anthropic.Anthropic(api_key="{{CLE_ANTHROPIC}}")\n', valeurs))
        self.ecrire(".mcp.json", faux_secrets.remplir('{"mcpServers": {"gh": {"command": "npx", "env": {"T": "{{TOKEN_GITHUB}}"}}}}', valeurs))
        res = scanner(self.dossier, reglages=Reglages())
        tout = rapport.court(res) + rapport.markdown(res) + json.dumps(rapport.en_json(res), ensure_ascii=False)
        for nom in ("CLE_ANTHROPIC", "TOKEN_GITHUB"):
            self.assertNotIn(valeurs[nom], tout)
            self.assertNotIn(valeurs[nom][8:-5], tout)
        self.assertIn(masquer(valeurs["CLE_ANTHROPIC"]), tout)

    def test_format_masque(self):
        cle = "sk-" + "ant-" + "api03-" + "abcdefghijklmnopqrstuvwxyz-a4f2"
        self.assertEqual(masquer(cle), "sk-ant-…a4f2")
        self.assertEqual(masquer("court"), "****")


class TestRapports(Base):
    def test_rapport_court_une_ligne_par_faille(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        res = scanner(self.dossier, reglages=Reglages())
        lignes = rapport.court(res).splitlines()
        self.assertTrue(lignes[0].startswith("Ikerle · score "))
        self.assertEqual(len(lignes) - 1, len(res.ouverts))
        self.assertRegex(lignes[1], r"^CRITIQUE C02 agent\.py:4 .+ → .+$")

    def test_json_pour_zaindari(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        donnees = rapport.en_json(scanner(self.dossier, reglages=Reglages()))
        self.assertEqual(donnees["outil"], "ikerle")
        self.assertTrue(donnees["bloquant_mise_en_ligne"])
        self.assertEqual(donnees["tokens"], 0)
        self.assertIn("C02", {f["regle"] for f in donnees["failles"]})
        json.dumps(donnees)


class TestCommandes(Base):
    def test_scan_echec_sur_critique(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        code, sortie, _ = self.lancer("scan", str(self.dossier), "--echec-sur", "critique")
        self.assertEqual(code, 1)
        self.assertIn("CRITIQUE C02", sortie)

    def test_scan_propre_code_zero(self):
        self.ecrire("main.py", "print('bonjour')\n")
        code, _, _ = self.lancer("scan", str(self.dossier), "--echec-sur", "faible")
        self.assertEqual(code, 0)

    def test_dossier_ikerle_ignore_par_git(self):
        self.ecrire("main.py", "print('bonjour')\n")
        self.lancer("scan", str(self.dossier))
        etat = self.dossier / ".ikerle"
        self.assertTrue((etat / "dernier-rapport.json").is_file())
        self.assertTrue((etat / "journal.log").is_file())
        self.assertIn("*", (etat / ".gitignore").read_text(encoding="utf-8"))
        self.assertEqual(len((etat / "historique.jsonl").read_text(encoding="utf-8").splitlines()), 1)

    def test_sans_ecriture(self):
        self.ecrire("main.py", "print('bonjour')\n")
        self.lancer("scan", str(self.dossier), "--sans-ecriture")
        self.assertFalse((self.dossier / ".ikerle").exists())

    def test_scan_ne_modifie_pas_le_projet(self):
        self.ecrire("agent.py", CODE_EVAL.format(""))
        avant = {p: p.read_bytes() for p in self.dossier.rglob("*") if p.is_file()}
        self.lancer("scan", str(self.dossier))
        apres = {p: p.read_bytes() for p in self.dossier.rglob("*") if p.is_file() and ".ikerle" not in p.parts}
        self.assertEqual(avant, apres)

    def test_demo_franchit_la_porte(self):
        code, sortie, _ = self.lancer("demo")
        self.assertEqual(code, 0, sortie)
        self.assertIn("Porte franchie.", sortie)

    def test_regles(self):
        code, sortie, _ = self.lancer("regles", "--toutes")
        self.assertEqual(code, 0)
        self.assertIn("sur 67 au catalogue", sortie)

    def test_commande_prevue(self):
        code, _, erreurs = self.lancer("sonde", "--url", "http://localhost:3000")
        self.assertEqual(code, 2)
        self.assertIn("phase 4", erreurs)

    @unittest.skipUnless(shutil.which("git"), "git absent")
    def test_changed(self):
        subprocess.run(["git", "init", "-q"], cwd=self.dossier, check=True)
        subprocess.run(["git", "-c", "user.email=t@t.example", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init"], cwd=self.dossier, check=True)
        self.ecrire("ancien.py", CODE_EVAL.format(""))
        subprocess.run(["git", "add", "."], cwd=self.dossier, check=True)
        subprocess.run(["git", "-c", "user.email=t@t.example", "-c", "user.name=t", "commit", "-q", "-m", "a"], cwd=self.dossier, check=True)
        self.ecrire("nouveau.py", CODE_EVAL.format(""))
        res = scanner(self.dossier, seulement_modifies=True, reglages=Reglages())
        chemins = {c.chemin for c in res.constats}
        self.assertEqual(chemins, {"nouveau.py"})


if __name__ == "__main__":
    unittest.main()


class TestProfilAutreOutil(Base):
    """Le moteur sert aussi d'autres outils (Sendo) : nom, identifiants, réglages et dossier propres."""

    def profil(self):
        from ikerle.modeles import Gravite, Profil, Regle

        def detecter(fichier):
            for i, ligne in enumerate(fichier.lignes, 1):
                if "TODO" in ligne:
                    yield REGLE.constat(fichier, i, "TODO trouvé")

        REGLE = Regle(id="X01", titre="TODO", gravite=Gravite.MOYENNE, owasp=(), methode="R", motif="TODO",
                      conditions="toujours", correctif="terminer le code", detecter=detecter)
        return Profil(nom="outil", titre="Outil", version="9.9", motif_id=r"X\d{2}", catalogue=(REGLE,),
                      objectif=80, mot=("problème", "problèmes"), feminin=False)

    def test_ignore_reglages_et_dossier_propres(self):
        from ikerle.moteur import enregistrer

        profil = self.profil()
        self.ecrire("a.py", "x = 1  # TODO\ny = 2  # TODO  outil: ignore[X01] reporté au prochain sprint\n")
        self.ecrire("b.py", "z = 3  # TODO  ikerle: ignore[X01] ce commentaire n'est pas celui de l'outil\n")
        self.ecrire(".outil.json", json.dumps({"exclure": ["vendu/"]}))
        self.ecrire("vendu/c.py", "# TODO\n")
        resultat = scanner(self.dossier, profil=profil)
        self.assertEqual([(c.chemin, c.ligne) for c in resultat.ouverts], [("a.py", 1), ("b.py", 1)])
        self.assertEqual(len(resultat.ignores), 1)
        self.assertEqual(resultat.score, 92)
        court = rapport.court(resultat)
        self.assertTrue(court.startswith("Outil · score 92/100 · 2 problèmes (2 moyennes)"))
        donnees = rapport.en_json(resultat)
        self.assertEqual((donnees["outil"], donnees["version"], donnees["objectif"]), ("outil", "9.9", 80))
        self.assertIn("Problèmes ouverts", rapport.markdown(resultat))
        enregistrer(resultat, donnees)
        self.assertTrue((self.dossier / ".outil" / "dernier-rapport.json").is_file())
        self.assertFalse((self.dossier / ".ikerle").exists())
        self.assertIn("2 problèmes ouverts, 1 ignorés", (self.dossier / ".outil" / "journal.log").read_text(encoding="utf-8"))

    def test_projet_sans_probleme(self):
        resultat = scanner(self.dossier, profil=self.profil())
        self.assertIn("aucun problème ouvert", rapport.court(resultat))
