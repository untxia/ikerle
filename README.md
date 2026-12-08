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
ikerle demo                              # faux projet vulnérable, vérifie la porte de la phase 1
ikerle scan ../buruzagi                  # rapport court, une ligne par faille
ikerle scan . --changed                  # seulement les fichiers modifiés (git)
ikerle scan . --format markdown --sortie rapport.md
ikerle scan . --format json              # export pour le dashboard de Zaindari
ikerle scan . --echec-sur critique       # code de sortie 1 si faille critique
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

## Ce que fait la phase 1

- 32 vérifications actives : familles A (secrets), B (injection de prompt), C (outils), D (sorties du modèle), H (fuite du prompt système), I (coûts).
- Analyse syntaxique (AST) pour Python, motifs pour JS, TS, Svelte, Vue et SQL.
- Les 35 autres vérifications du catalogue (MCP, Claude Code, Supabase, tests d'attaque, multi-agents) arrivent dans les phases 2 à 5.

## Tests

```bash
python -m unittest discover -s tests -t .
```

Chaque règle a un exemple vulnérable et un exemple sain ; les faux secrets sont générés pendant les tests et ne sont jamais écrits dans le dépôt.
