# Ikerle

Ikerle (« chercheur » en basque) trouve les failles de sécurité de mes agents IA et de mes projets logiciels, les classe par gravité et propose le correctif. Les règles fixes tournent sans IA : un scan coûte 0 token.

Cahier des charges : [`docs/CAHIER-DES-CHARGES.md`](docs/CAHIER-DES-CHARGES.md).

## Installation

Python 3.11 ou plus récent, aucune dépendance externe.

```bash
git clone git@github.com:untxia/ikerle.git
cd ikerle
pip install -e .          # ou : python -m ikerle …
```

## Utilisation

```bash
ikerle demo                              # faux projet vulnérable, vérifie les portes des phases 1 et 2
ikerle init ../mon-projet                # montre ce qu'Ikerle installerait (rien n'est écrit)
ikerle init ../mon-projet --appliquer    # crée ce qui manque, sans rien écraser, puis premier scan
ikerle scan ../buruzagi                  # rapport court, une ligne par faille
ikerle scan . --changed                  # seulement les fichiers modifiés (git)
ikerle scan . --format markdown --sortie rapport.md
ikerle scan . --format json              # export pour le dashboard de Zaindari
ikerle scan . --format sarif --sortie ikerle.sarif   # onglet Security de GitHub
ikerle scan . --echec-sur critique       # code de sortie 1 si faille critique
ikerle scan . --approuver-mcp            # approuver l'état actuel des serveurs MCP (E02)
ikerle scan . --ia ollama --budget 20000 # triage IA des cas « à vérifier » (Ollama local, Haiku en secours)
ikerle deps .                            # failles connues des dépendances (OSV.dev, réseau)
ikerle deps . --hors-ligne               # relit le dernier résultat d'OSV.dev, sans réseau
ikerle regles --toutes                   # les 67 vérifications et leurs références OWASP
```

Exemple de rapport court :

```text
Ikerle · score 75/100 · 1 faille (1 critique) · 12 fichiers · 0 token · 0.1 s
CRITIQUE C02 src/agent.py:42 eval() exécute du code construit à l'exécution dans un agent IA → liste fermée d'actions autorisées, jamais d'exécution de la réponse
```

## Ignorer une alerte justifiée

Sur la ligne concernée ou juste au-dessus, avec une raison :

```python
resultat = eval(expr)  # ikerle: ignore[C02] bac à sable isolé, expressions arithmétiques seulement
```

Ou dans `.ikerle.json`, avec une raison et une date d'expiration obligatoires :

```json
{
  "exclure": ["exemples/"],
  "echec_sur": "critique",
  "ignorer": [
    { "regle": "I04", "fichier": "app/api/chat/route.ts", "raison": "chatbot public du site, limite de requêtes active", "expire": "2027-03-31" }
  ]
}
```

## Score et gravités

| Gravité | Points retirés | Effet |
| --- | --- | --- |
| Critique | 25 | bloque commit, fusion et mise en ligne |
| Élevée | 10 | bloque la mise en ligne |
| Moyenne | 4 | signalée |
| Faible | 1 | signalée |

Score = 100 moins les points retirés, minimum 0. Objectif : 90 ou plus avant toute mise en ligne.

## Démarrer un projet : `ikerle init`

`ikerle init` montre d'abord la liste de ce qu'il propose ; rien n'est écrit sans `--appliquer`, et un fichier existant n'est jamais écrasé (il devient une remarque avec la ligne à ajouter).

| Fichier | Rôle |
| --- | --- |
| `.ikerle.json` | réglages : dossiers exclus, alertes ignorées (raison et date obligatoires), blocage sur « critique » |
| `.git/hooks/pre-commit` | bloque le commit si une faille critique apparaît dans les fichiers modifiés (0 token) ; respecte `core.hooksPath` |
| `.github/workflows/ikerle.yml` | à chaque push et pull request : `ikerle deps`, puis scan en SARIF envoyé à l'onglet Security ; une faille critique fait échouer la vérification |
| `.claude/settings.json` | Claude Code ne lit ni `.env` ni `~/.ssh` (règle F06) |
| `.claude/skills/ikerle/SKILL.md` | « vérifie la sécurité » dans Claude Code lance la bonne commande |
| `CLAUDE.md` | section « Sécurité (Ikerle) » ajoutée à la fin, une seule fois |

L'onglet Security est gratuit pour un dépôt public ; un dépôt privé demande GitHub Advanced Security. Pour bloquer la fusion, rendre la vérification « ikerle » obligatoire dans la protection de la branche.

## Dépendances : `ikerle deps`

`ikerle deps` lit les versions exactes (`package-lock.json`, `poetry.lock`, `uv.lock`, `requirements*.txt` avec `==`) et interroge OSV.dev : seuls les noms et versions de paquets publics partent, jamais le code. Le résultat est gardé dans `.ikerle/cache-osv.json` ; ensuite `ikerle scan` le relit sans réseau (règle E07).

## Ce que font les phases 1, 2 et 3

- 54 vérifications actives : familles A (secrets), B (injection de prompt), C (outils), D (sorties du modèle), E (MCP et chaîne d'approvisionnement), F (Claude Code), G (mémoire, RAG, Supabase), H (fuite du prompt système), I (coûts).
- Analyse syntaxique (AST) pour Python, motifs pour JS, TS, Svelte, Vue, SQL et les configs (MCP en JSON ou JSONC, réglages de Claude Code, migrations Supabase).
- Empreintes des serveurs MCP (E02) : enregistrées au premier scan dans `.ikerle/empreintes-mcp.json` ; un serveur qui change (version, paquet, URL) est signalé jusqu'à `ikerle scan --approuver-mcp`.
- Les 13 autres vérifications (tests d'attaque, multi-agents, confiance humain-agent) arrivent dans les phases 4 et 5.

## Triage IA économe : `ikerle scan --ia`

Les règles fixes tournent toujours d'abord, à 0 token. Avec `--ia`, seuls les constats marqués « à vérifier » sont relus par un modèle :

- un extrait de 10 lignes autour de la ligne signalée, jamais le dépôt ; les secrets sont masqués avant tout envoi ;
- 8 cas par requête, réponse JSON courte : confirmé ou faux positif, avec un correctif en 20 mots au plus ;
- Ollama en local d'abord (`qwen3:8b`, 0 €) ; Claude Haiku seulement avec `--ia haiku` ou si Ollama est indisponible et qu'une clé `ANTHROPIC_API_KEY` est présente ;
- cache dans `.ikerle/cache-ia.json` : un extrait déjà jugé n'est jamais renvoyé, le 2e scan identique coûte 0 token ;
- plafond par scan (`--budget`, ou `budget_tokens` dans `.ikerle.json`, 20 000 par défaut) : arrêt net au-delà, les cas restants gardent « à vérifier ».

Un cas confirmé devient « confirmée », un faux positif sort du score. Le rapport dit le fournisseur, les tokens dépensés et les cas repris du cache.

## Tests

```bash
python -m unittest discover -s tests -t .
```

Chaque règle a un exemple vulnérable et un exemple sain ; les faux secrets sont générés pendant les tests et ne sont jamais écrits dans le dépôt.
