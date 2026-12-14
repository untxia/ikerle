"""Faux positifs relevés au scan du 14/12/2026 sur Zaindari, Jakin, Langile et Bilatu : chaque cas sain reste muet,
et le cas vulnérable voisin est toujours trouvé (la correction n'aveugle pas la règle)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ikerle import faux_secrets
from ikerle.analyse import utilise_llm
from ikerle.demo import ecrire_exemples
from ikerle.modeles import Fichier
from ikerle.moteur import Reglages, scanner
from ikerle.regles import PAR_ID


def trouves(regle: str, fichiers: dict[str, str]) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="ikerle-fp-") as d:
        ecrire_exemples(Path(d), fichiers, faux_secrets.generer())
        res = scanner(d, regles=[PAR_ID[regle]], reglages=Reglages())
        return [f"{c.chemin}:{c.ligne}" for c in res.constats if c.regle == regle]


AGENT_JS = "import ollama from 'ollama';\n"


class TestDetectionIA(unittest.TestCase):
    def fichier(self, chemin: str, texte: str) -> Fichier:
        return Fichier(racine=Path("."), chemin=chemin, texte=texte)

    def test_libelle_python_ne_fait_pas_un_agent(self):
        scanner_secrets = 'MOTIFS = {\n    "Clé API Anthropic": r"sk-ant-[A-Za-z0-9]{20,}",  # openai aussi\n}\n'
        self.assertFalse(utilise_llm(self.fichier("zaindari.py", scanner_secrets)))

    def test_vrai_agent_python(self):
        self.assertTrue(utilise_llm(self.fichier("agent.py", "import anthropic\nclient = anthropic.Anthropic()\n")))
        self.assertTrue(utilise_llm(self.fichier("agent.py", "import requests\nr = requests.post('http://127.0.0.1:11434/api/chat')\n")))
        self.assertTrue(utilise_llm(self.fichier("agent.py", "r = client.messages.create(model=m)\n")))

    def test_commentaire_javascript(self):
        self.assertFalse(utilise_llm(self.fichier("web/app.js", "// Une question à Ollama peut durer.\n/* openai */\nfetch(path);\n")))
        self.assertTrue(utilise_llm(self.fichier("src/a.mjs", "const u = 'http://127.0.0.1:11434/api/chat'; // modèle local\n")))

    def test_projet_dont_seuls_les_tests_citent_une_ia(self):
        projet = {"app.py": "def somme(a, b):\n    return a + b\n",
                  "page.html": "<div id='x'></div><script>x.innerHTML = donnees;</script>\n",
                  "tests/test_sonde.py": 'URL = "http://localhost:3000/api/chat"\n'}
        self.assertEqual(trouves("D01", projet), [])
        projet["app.py"] = "import anthropic\n"
        self.assertEqual(trouves("D01", projet), ["page.html:1"])


class TestC05(unittest.TestCase):
    def test_adresse_de_configuration(self):
        sain = AGENT_JS + "const r = await fetch(new URL('/api/chat', CONFIG.ollamaUrl), { method: 'POST' });\n" \
                          "const s = await fetch(config.ollamaUrl + path, { method: 'POST' });\n"
        self.assertEqual(trouves("C05", {"src/extraction.mjs": sain}), [])
        self.assertEqual(trouves("C05", {"src/outil.mjs": AGENT_JS + "const r = await fetch(urlDuModele);\n"}), ["src/outil.mjs:2"])

    def test_garde_anti_ssrf(self):
        sain = AGENT_JS + "import { BlockList } from 'node:net';\nconst r = await fetch(u, { redirect: 'manual' });\n"
        self.assertEqual(trouves("C05", {"src/net.mjs": sain}), [])

    def test_python_configuration(self):
        sain = "import anthropic, requests\nr = requests.get(CONFIG['ollama'] + '/api/tags')\n"
        self.assertEqual(trouves("C05", {"agent.py": sain}), [])


class TestD03(unittest.TestCase):
    def test_schema_impose_a_ollama(self):
        sain = AGENT_JS + "const r = await ollama.chat({ model, format: FORMAT, messages });\nconst d = JSON.parse(r.message.content);\n"
        self.assertEqual(trouves("D03", {"src/extraction.mjs": sain}), [])

    def test_mode_json_sans_schema_reste_signale(self):
        fragile = AGENT_JS + "const r = await ollama.chat({ model, format: 'json', messages });\nconst d = JSON.parse(r.message.content);\n"
        self.assertEqual(trouves("D03", {"src/extraction.mjs": fragile}), ["src/extraction.mjs:3"])


class TestG03(unittest.TestCase):
    SQL = ("create or replace function rag_search(p_project text, p_embedding text) returns setof text language sql as $$\n"
           "  select content from rag_chunks {filtre} order by embedding <=> p_embedding::vector limit 6\n$$;\n")

    def test_filtre_par_projet(self):
        self.assertEqual(trouves("G03", {"sql/schema.sql": self.SQL.format(filtre="where project = p_project")}), [])
        self.assertEqual(trouves("G03", {"sql/schema.sql": self.SQL.format(filtre="")}), ["sql/schema.sql:1"])


class TestH02(unittest.TestCase):
    def test_mot_dans_un_message(self):
        sain = AGENT_JS + "console.log(`Clé créée dans ${CONFIG.fichierCle}. Ne la copie dans aucune conversation.`);\n"
        self.assertEqual(trouves("H02", {"src/cli.mjs": sain}), [])
        fragile = AGENT_JS + "console.log(`Échange : ${conversation}`);\n"
        self.assertEqual(trouves("H02", {"src/cli.mjs": fragile}), ["src/cli.mjs:2"])


class TestF07(unittest.TestCase):
    REGLAGES = '{ "permissions": { "deny": ["Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)"] } }\n'

    def test_liste_yaml_sans_garde(self):
        agent = "---\nname: audit\ntools:\n  - Bash\n  - WebSearch\n---\nAudite.\n"
        self.assertEqual(trouves("F07", {"agents/audit.md": agent}), ["agents/audit.md:3"])

    def test_bash_retire_ou_pas_de_web(self):
        retire = "---\nname: audit\ntools: Bash, WebFetch\ndisallowedTools: Bash\n---\n"
        sans_web = "---\nname: deploiement\ntools: Read, Grep, Bash\n---\n"
        self.assertEqual(trouves("F07", {"agents/a.md": retire, "agents/b.md": sans_web}), [])

    def test_navigateur_mcp(self):
        agent = "---\nname: veille\ntools: Bash, mcp__playwright__browser_navigate\n---\n"
        self.assertEqual(trouves("F07", {".claude/agents/veille.md": agent}), [".claude/agents/veille.md:3"])


if __name__ == "__main__":
    unittest.main()
