"""Chaque règle active doit déclencher sur son exemple vulnérable et rester muette sur son exemple sain."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ikerle import faux_secrets
from ikerle.analyse import ressemble_faux_exemple
from ikerle.demo import ecrire_exemples
from ikerle.moteur import Reglages, scanner
from ikerle.regles import CATALOGUE, FAMILLES, regles_actives


def _scanner_exemple(regle, exemples):
    with tempfile.TemporaryDirectory(prefix="ikerle-test-") as d:
        ecrire_exemples(Path(d), exemples, faux_secrets.generer())
        return scanner(d, regles=[regle], reglages=Reglages())


class TestCatalogue(unittest.TestCase):
    def test_67_verifications_en_11_familles(self):
        self.assertEqual(len(CATALOGUE), 67)
        self.assertEqual({r.famille for r in CATALOGUE}, set(FAMILLES) - {"V"})  # V : règles de veille, propres à chaque poste
        self.assertEqual(len({r.id for r in CATALOGUE}), 67)

    def test_toutes_les_familles_actives(self):
        actives = {r.famille for r in regles_actives()}
        self.assertEqual(actives, set("ABCDEFGHIJK"))
        for r in CATALOGUE:
            if r.famille in "ABCDEFGHI" and r.methode != "T":
                self.assertTrue(r.active, f"{r.id} devrait être active (phases 1 et 2)")

    def test_champs_obligatoires(self):
        for r in regles_actives():
            with self.subTest(regle=r.id):
                for champ in ("titre", "motif", "conditions", "correctif"):
                    self.assertTrue(getattr(r, champ), f"{r.id}.{champ} vide")
                self.assertTrue(r.owasp)
                self.assertTrue(r.exemple_vulnerable, f"{r.id} sans exemple vulnérable")
                self.assertTrue(r.exemple_sain, f"{r.id} sans exemple sain")
                self.assertIn(r.methode, {"R", "R+IA", "T", "V"})


class TestExemples(unittest.TestCase):
    def test_exemple_vulnerable_detecte(self):
        for r in regles_actives():
            with self.subTest(regle=r.id):
                res = _scanner_exemple(r, r.exemple_vulnerable)
                self.assertTrue(any(c.regle == r.id for c in res.constats), f"{r.id} ne détecte pas son exemple vulnérable")
                self.assertFalse(res.avertissements, res.avertissements)

    def test_exemple_sain_muet(self):
        for r in regles_actives():
            with self.subTest(regle=r.id):
                res = _scanner_exemple(r, r.exemple_sain)
                trouves = [f"{c.chemin}:{c.ligne} {c.message}" for c in res.constats if c.regle == r.id]
                self.assertEqual(trouves, [], f"{r.id} déclenche sur son exemple sain")

    def test_aucun_secret_complet_dans_le_depot(self):
        """Les exemples contiennent des marqueurs, jamais de vraie forme de clé."""
        from ikerle.regles.secrets import CLES_IA, JWT, SECRETS_CONNUS
        racine = Path(__file__).resolve().parent.parent
        for chemin in list(racine.rglob("*.py")) + list(racine.rglob("*.md")) + list(racine.rglob("*.json")):
            if any(p in chemin.parts for p in (".git", ".ikerle", "__pycache__")):
                continue
            texte = chemin.read_text(encoding="utf-8")
            for _, motif in CLES_IA + SECRETS_CONNUS:
                for m in motif.finditer(texte):
                    self.fail(f"motif de secret dans {chemin.name} : {m.group(0)[:12]}…")
            self.assertIsNone(JWT.search(texte), f"jeton JWT dans {chemin.name}")


class TestDepotPropre(unittest.TestCase):
    def test_aucun_caractere_invisible_dans_le_depot(self):
        """B06 appliquée à Ikerle lui-même, règles et tests compris."""
        b06 = next(r for r in CATALOGUE if r.id == "B06")
        racine = Path(__file__).resolve().parent.parent
        res = scanner(racine, regles=[b06], reglages=Reglages())
        self.assertEqual([f"{c.chemin}:{c.ligne}" for c in res.constats], [])


class TestCasLimites(unittest.TestCase):
    """Faux positifs connus à ne pas réintroduire."""

    def _regle(self, id_):
        return next(r for r in CATALOGUE if r.id == id_)

    def _constats(self, id_, fichiers):
        return [c for c in _scanner_exemple(self._regle(id_), fichiers).constats if c.regle == id_]

    def test_c02_ignore_model_eval_pytorch(self):
        self.assertEqual(self._constats("C02", {"train.py": "import torch\nmodel.eval()\n"}), [])

    def test_c02_ignore_regex_exec_js(self):
        self.assertEqual(self._constats("C02", {"a.js": "const m = /a(b)/.exec(texte);\n"}), [])

    def test_c03_commande_constante(self):
        self.assertEqual(self._constats("C03", {"a.py": "import os\nos.system('clear')\n"}), [])

    def test_c04_fichier_du_module_et_dossier_temporaire(self):
        entete = "import anthropic, tempfile\nfrom pathlib import Path\nclient = anthropic.Anthropic()\n"
        sains = entete + 'TARIFS = Path(__file__).with_name("tarifs.json")\nDOSSIER = Path(tempfile.mkdtemp(prefix="x-"))\n'
        self.assertEqual(self._constats("C04", {"agent.py": sains}), [])
        melange = entete + "def lire(nom_fichier: str):\n    return open(Path(__file__).parent / nom_fichier).read()\n"
        self.assertTrue(self._constats("C04", {"agent.py": melange}), "un nom de fichier venu de l'agent reste signalé")

    def test_c06_gabarit_sql_etiquete(self):
        code = "import postgres from 'postgres';\nconst sql = postgres();\nconst r = await sql`SELECT * FROM clients WHERE id = ${id}`;\n"
        self.assertEqual(self._constats("C06", {"db.ts": code}), [])

    def test_a08_faux_exemples(self):
        code = 'API_KEY = "your-api-key-here"\nTOKEN = "<TOKEN>"\nmax_tokens = "1024abcdEF"\nPASSWORD = "${DB_PASSWORD}"\n'
        self.assertEqual(self._constats("A08", {"config.py": code}), [])

    def test_a01_ignore_env_local(self):
        self.assertEqual(self._constats("A01", {".env": "ANTHROPIC_API_KEY={{CLE_ANTHROPIC}}\n"}), [])

    def test_a01_detecte_env_example(self):
        self.assertTrue(self._constats("A01", {".env.example": "ANTHROPIC_API_KEY={{CLE_ANTHROPIC}}\n"}))

    def test_d01_vidage_innerhtml(self):
        self.assertEqual(self._constats("D01", {"a.js": "liste.innerHTML = '';\n"}), [])

    def test_d01_purify_sur_la_ligne(self):
        self.assertEqual(self._constats("D01", {"a.js": "el.innerHTML = DOMPurify.sanitize(reponse);\n"}), [])

    def test_h02_longueur_seulement(self):
        code = "import OpenAI from 'openai';\nconsole.log('appel', messages.length);\n"
        self.assertEqual(self._constats("H02", {"a.ts": code}), [])

    def test_i02_anthropic_impose_max_tokens(self):
        code = 'import anthropic\nc = anthropic.Anthropic()\nc.messages.create(model="claude-haiku-4-5", max_tokens=100, messages=[])\n'
        self.assertEqual(self._constats("I02", {"a.py": code}), [])

    def test_i04_middleware_global(self):
        fichiers = dict(self._regle("I04").exemple_vulnerable)
        fichiers = {
            "src/hooks.server.ts": "export const handle = async ({ event, resolve }) => {\n  const session = await event.locals.auth();\n  if (!session) return new Response('Non autorisé', { status: 401 });\n  return resolve(event);\n};\n",
            "src/routes/api/chat/+server.ts": "import Anthropic from '@anthropic-ai/sdk';\nconst client = new Anthropic();\nexport async function POST({ request }) {\n  return new Response('ok');\n}\n",
        }
        self.assertEqual(self._constats("I04", fichiers), [])

    def test_b06_caracteres_invisibles_hors_prompt(self):
        self.assertTrue(self._constats("B06", {"notes.txt": "texte\u200b caché\n"}))


if __name__ == "__main__":
    unittest.main()


class TestClesAleatoires(unittest.TestCase):
    """Une vraie clé tirée au hasard peut contenir « xxx » ou « test » : elle reste une vraie clé."""

    def test_cle_longue_avec_mot_d_exemple_detectee(self):
        cle = faux_secrets.generer()["CLE_ANTHROPIC"]
        piegee = cle[:40] + "xxx" + cle[43:]
        self.assertFalse(ressemble_faux_exemple(piegee))
        self.assertTrue(ressemble_faux_exemple("sk" + "-ant-" + "x" * 40))
        self.assertTrue(ressemble_faux_exemple("sk" + "-ant-api03-your-real-key-goes-here-please-replace-it-now"))
        self.assertTrue(ressemble_faux_exemple("sk" + "-ant-api03-" + cle[13:80] + "<VOTRE_CLE>"))

    def test_faux_secrets_jamais_pris_pour_un_exemple(self):
        for _ in range(300):
            for nom, valeur in faux_secrets.generer().items():
                self.assertFalse(ressemble_faux_exemple(valeur), nom)
