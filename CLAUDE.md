# Ikerle

Chercheur en sécurité pour mes agents IA et mes projets logiciels. Le cahier des charges complet est dans `docs/CAHIER-DES-CHARGES.md` : le relire avant toute nouvelle phase.

## État

- Phase 1 (socle) livrée : moteur, familles A, B, C, D, H, I (32 règles actives), rapport court, Markdown et JSON, `ikerle demo`.
- Phases suivantes : 2 configs et CI (E, F, G, OSV.dev, hook, GitHub Action, SARIF), 3 triage IA, 4 tests d'attaque, 5 veille et liens avec Zaindari et Buruzagi.
- Ne pas commencer une phase avant que la précédente ait passé sa porte et que je l'aie validée.

## Règles de construction

- Python 3.11 ou plus récent, bibliothèque standard uniquement. Doit tourner sous Windows, WSL, Linux Mint et GitHub Actions.
- Règles fixes d'abord (0 token). L'IA reste une option (Ollama puis Haiku), avec cache et budget.
- Aucun secret, vrai ou faux, écrit dans le dépôt. Les exemples utilisent des marqueurs `{{CLE_ANTHROPIC}}` remplis à la volée par `ikerle/faux_secrets.py`. Construire les préfixes de clés par concaténation (`"sk-" + "ant-"`).
- Jamais de caractère invisible littéral dans le code : écrire `\u200b`. Le test `test_aucun_caractere_invisible_dans_le_depot` le vérifie.
- Messages, rapports et commentaires en français.
- Ikerle ne modifie jamais un projet scanné : il écrit seulement dans `.ikerle/`, qui contient son propre `.gitignore`.

## Ajouter une règle

Chaque règle est un objet `Regle` dans `ikerle/regles/<famille>.py` avec : identifiant, titre, gravité, références OWASP, méthode (R, R+IA, T, V), motif, conditions, correctif court, exemple vulnérable, exemple sain, fonction `detecter`. Les tests vérifient automatiquement que l'exemple vulnérable déclenche et que l'exemple sain reste muet.

## Commandes utiles

```bash
python -m unittest discover -s tests -t .   # tests (Python 3.11+)
python -m ikerle demo                       # porte de la phase 1
python -m ikerle scan chemin/du/projet      # rapport court, 0 token
python -m ikerle regles --toutes            # catalogue des 67 vérifications
```
