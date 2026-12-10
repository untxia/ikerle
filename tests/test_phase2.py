"""Phase 2 : configs (MCP, Claude Code, Supabase), dépendances OSV.dev, SARIF et ikerle init."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ikerle import cli, demarrage, faux_secrets, osv, rapport
from ikerle.configs import Dependance, definitions_outils, lire_json, serveurs_mcp
from ikerle.demo import verifier_sarif
from ikerle.modeles import Fichier
from ikerle.moteur import Reglages, scanner
from ikerle.regles import PAR_ID
from ikerle.regles.dependances import _distance_1
from ikerle.regles.mcp import _paquet_lance


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ikerle-p2-")
        self.dossier = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def ecrire(self, chemin: str, texte: str) -> None:
        cible = self.dossier / chemin
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_text(texte, encoding="utf-8")

    def lancer(self, *args: str) -> tuple[int, str, str]:
        sortie, erreurs = io.StringIO(), io.StringIO()
        with redirect_stdout(sortie), redirect_stderr(erreurs):
            code = cli.main(list(args))
        return code, sortie.getvalue(), erreurs.getvalue()

    def ids(self, *regles: str) -> list[str]:
        res = scanner(self.dossier, regles=[PAR_ID[r] for r in regles], reglages=Reglages())
        return [f"{c.regle} {c.chemin}:{c.ligne}" for c in res.constats]


class TestConfigs(Base):
    def test_jsonc_de_vscode(self):
        texte = '{\n  // serveurs\n  "servers": { "a": { "command": "npx", "args": ["x"], }, },\n  /* fin */\n}\n'
        self.assertEqual(lire_json(texte), {"servers": {"a": {"command": "npx", "args": ["x"]}}})
        f = Fichier(self.dossier, ".vscode/mcp.json", texte)
        self.assertEqual([s.nom for s in serveurs_mcp(f)], ["a"])

    def test_definitions_outils_js_et_python(self):
        js = Fichier(self.dossier, "s.ts", 'server.registerTool("lire", { title: "Lire", description: "Lit une note.", inputSchema: {} }, f);\n')
        py = Fichier(self.dossier, "s.py", 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n\n@mcp.tool(name="lire")\ndef f():\n    """Lit une note."""\n')
        self.assertEqual([(d.nom, d.description) for d in definitions_outils(js)], [("lire", "Lit une note.")])
        self.assertEqual([(d.nom, d.description, d.mcp) for d in definitions_outils(py)], [("lire", "Lit une note.", True)])

    def test_lanceurs_e03(self):
        def serveur(commande, args):
            texte = json.dumps({"mcpServers": {"s": {"command": commande, "args": args}}})
            return serveurs_mcp(Fichier(self.dossier, ".mcp.json", texte))[0]

        self.assertEqual(_paquet_lance(serveur("npx", ["-y", "@scope/serveur@1.2.3"])), ("@scope/serveur@1.2.3", True))
        self.assertEqual(_paquet_lance(serveur("npx", ["-y", "serveur@latest"])), ("serveur@latest", False))
        self.assertEqual(_paquet_lance(serveur("cmd", ["/c", "npx", "-y", "serveur"])), ("serveur", False))
        self.assertEqual(_paquet_lance(serveur("uvx", ["--from", "outil==0.4.1", "outil-mcp"])), ("outil==0.4.1", True))
        self.assertEqual(_paquet_lance(serveur("node", ["serveur.js"])), ("", True))

    def test_faute_de_frappe(self):
        self.assertTrue(_distance_1("expresss", "express"))
        self.assertTrue(_distance_1("reqeusts", "requests"))
        self.assertFalse(_distance_1("express", "express"))
        self.assertFalse(_distance_1("flask-cors", "flask"))


class TestRegles(Base):
    def test_e04_localhost_accepte(self):
        self.ecrire(".mcp.json", '{ "mcpServers": { "local": { "type": "http", "url": "http://localhost:8080/mcp" } } }')
        self.assertEqual(self.ids("E04"), [])

    def test_e08_package_json(self):
        self.ecrire("package.json", '{ "dependencies": { "react": "^18.3.1", "lodash": "*", "zod": "latest", "local": "file:../x" } }')
        res = scanner(self.dossier, regles=[PAR_ID["E08"]], reglages=Reglages())
        self.assertEqual(len(res.constats), 1)
        self.assertIn("2 dépendance(s)", res.constats[0].message)

    def test_f06_seulement_avec_claude_code(self):
        self.ecrire("main.py", "print(1)\n")
        self.assertEqual(self.ids("F06"), [])
        self.ecrire("CLAUDE.md", "# Projet\n")
        self.assertEqual(self.ids("F06"), ["F06 CLAUDE.md:1"])

    def test_g01_seulement_supabase(self):
        self.ecrire("schema.sql", "create table notes (id int);\n")
        self.assertEqual(self.ids("G01"), [])
        self.ecrire("supabase/config.toml", "project_id = 'x'\n")
        self.assertEqual(self.ids("G01"), ["G01 schema.sql:1"])
        self.ecrire("supabase/migrations/2.sql", 'alter table "public"."notes" enable row level security;\n')
        self.assertEqual(self.ids("G01"), [])


class TestDependances(Base):
    def transport(self, url, corps):
        if corps is not None:
            return {"results": [{"vulns": [{"id": "GHSA-aaaa"}]} if q["package"]["name"] == "lodash" else {} for q in corps["queries"]]}
        return {"id": "GHSA-aaaa", "aliases": ["CVE-2020-8203"], "summary": "Pollution de prototype",
                "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]}

    def test_osv_puis_e07(self):
        self.ecrire("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.15"},
                                                                                         "node_modules/zod": {"version": "3.23.8"}}}))
        deps = [Dependance("npm", "lodash", "4.17.15", "package-lock.json", 1), Dependance("npm", "zod", "3.23.8", "package-lock.json", 1)]
        paquets = osv.interroger(deps, transport=self.transport)
        self.assertEqual(paquets["npm/zod@3.23.8"], [])
        self.assertEqual(paquets["npm/lodash@4.17.15"][0]["gravite"], "critique")
        etat = self.dossier / ".ikerle"
        etat.mkdir()
        osv.ecrire_cache(self.dossier, paquets, etat)
        res = scanner(self.dossier, regles=[PAR_ID["E07"]], reglages=Reglages())
        self.assertEqual(len(res.constats), 1)
        c = res.constats[0]
        self.assertEqual(c.gravite.libelle, "critique")
        self.assertIn("CVE-2020-8203", c.message)
        self.assertIn("corrigé en 4.17.19", c.message)
        code, sortie, _ = self.lancer("deps", str(self.dossier), "--hors-ligne")
        self.assertEqual(code, 0)
        self.assertIn("CRITIQUE E07 package-lock.json", sortie)

    def test_osv_injoignable(self):
        def panne(url, corps):
            raise TimeoutError("délai dépassé")
        with self.assertRaises(OSError):
            osv.interroger([Dependance("npm", "a", "1.0.0", "p", 1)], transport=panne)


class TestSarif(Base):
    def test_structure_sans_les_alertes_ignorees(self):
        self.ecrire("agent.py", "import anthropic\nr = eval(x)  # ikerle: ignore[C02] bac à sable de test\n\nexec(y)\n")
        res = scanner(self.dossier, reglages=Reglages())
        donnees = rapport.sarif(res)
        self.assertEqual(verifier_sarif(donnees), [])
        resultats = donnees["runs"][0]["results"]
        lignes = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in resultats if r["ruleId"] == "C02"]
        self.assertNotIn(2, lignes)  # ignorée avec raison : pas d'alerte ouverte sur GitHub
        self.assertIn(4, lignes)
        code, sortie, _ = self.lancer("scan", str(self.dossier), "--format", "sarif", "--sans-ecriture")
        self.assertEqual(json.loads(sortie)["version"], "2.1.0")


class TestInit(Base):
    def test_rien_ecrit_sans_appliquer(self):
        code, sortie, _ = self.lancer("init", str(self.dossier))
        self.assertEqual(code, 0)
        self.assertIn("Rien n'est écrit", sortie)
        self.assertIn("pas de dépôt git", sortie)
        self.assertEqual(list(self.dossier.iterdir()), [])

    def test_rien_n_est_ecrase(self):
        self.ecrire(".claude/settings.json", '{ "permissions": { "allow": ["Bash(npm test:*)"] } }\n')
        self.ecrire("CLAUDE.md", "# Mon projet\n\nMes règles.\n")
        plan = demarrage.plan(self.dossier)
        self.assertTrue(any("permissions.deny" in r for r in plan.remarques))
        plan.appliquer()
        self.assertEqual((self.dossier / ".claude/settings.json").read_text(encoding="utf-8"), '{ "permissions": { "allow": ["Bash(npm test:*)"] } }\n')
        claude = (self.dossier / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertTrue(claude.startswith("# Mon projet\n\nMes règles.\n"))
        self.assertEqual(claude.count(demarrage.MARQUE_CLAUDE), 1)
        self.assertTrue((self.dossier / ".github/workflows/ikerle.yml").is_file())
        self.assertEqual(demarrage.plan(self.dossier).a_faire, [])

    @unittest.skipUnless(shutil.which("git"), "git absent")
    def test_hook_existant_garde(self):
        subprocess.run(["git", "init", "-q"], cwd=self.dossier, check=True)
        self.ecrire(".git/hooks/pre-commit", "#!/bin/sh\nnpm run lint\n")
        plan = demarrage.plan(self.dossier)
        self.assertTrue(any("hook pre-commit existe déjà" in r for r in plan.remarques))
        plan.appliquer()
        self.assertEqual((self.dossier / ".git/hooks/pre-commit").read_text(encoding="utf-8"), "#!/bin/sh\nnpm run lint\n")

    @unittest.skipUnless(shutil.which("git"), "git absent")
    def test_changed_voit_un_nom_accentue(self):
        # git échappe les noms accentués par défaut : le hook ne doit pas laisser passer « données.py ».
        subprocess.run(["git", "init", "-q"], cwd=self.dossier, check=True)
        self.ecrire("données.py", faux_secrets.remplir('import anthropic\nc = anthropic.Anthropic(api_key="{{CLE_ANTHROPIC}}")\n'))
        subprocess.run(["git", "add", "-A"], cwd=self.dossier, check=True)
        res = scanner(self.dossier, seulement_modifies=True, reglages=Reglages())
        self.assertIn("A01 données.py", [f"{c.regle} {c.chemin}" for c in res.constats])

    def test_workflow_epingle(self):
        texte = demarrage.workflow("v1.2.3")
        self.assertIn("ikerle@v1.2.3", texte)
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertIn(f"ikerle@{sha}", demarrage.workflow(sha))
        self.assertRegex(demarrage.reference_publiee(), r"^([0-9a-f]{40}|v\d+\.\d+\.\d+)$")
        self.assertIn("security-events: write", texte)
        self.assertIn("upload-sarif@v3", texte)


class TestEmpreintesMCP(Base):
    def test_premier_scan_puis_changement_puis_approbation(self):
        config = '{ "mcpServers": { "fichiers": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "./docs"] } } }\n'
        self.ecrire(".mcp.json", config)
        self.lancer("scan", str(self.dossier))
        self.assertTrue((self.dossier / ".ikerle/empreintes-mcp.json").is_file())
        self.assertEqual(self.ids("E02"), [])
        self.ecrire(".mcp.json", config.replace("1.0.0", "1.0.1"))
        self.assertEqual(self.ids("E02"), ["E02 .mcp.json:1"])
        _, sortie, _ = self.lancer("scan", str(self.dossier), "--approuver-mcp")
        self.assertIn("approuvées", sortie)
        self.assertEqual(self.ids("E02"), [])


if __name__ == "__main__":
    unittest.main()
