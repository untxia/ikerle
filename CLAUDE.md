# Ikerle

Chercheur en sécurité pour mes agents IA et mes projets logiciels. Le cahier des charges complet est dans `docs/CAHIER-DES-CHARGES.md` : le relire avant toute nouvelle phase.

## État

- Phase 1 (socle) livrée : moteur, familles A, B, C, D, H, I, rapport court, Markdown et JSON, `ikerle demo`.
- Phase 2 (configs et CI) livrée : familles E, F, G (54 règles actives), `ikerle deps` (OSV.dev), SARIF, `ikerle init` (hook pre-commit, GitHub Action, deny .env et ~/.ssh, skill, section CLAUDE.md). La démo vérifie la porte : vrai `git commit` bloqué par le hook, SARIF valide.
- Phase 3 (triage IA économe) livrée : `ikerle scan --ia ollama --budget 20000` (`ikerle/revue.py`). Seuls les cas « à vérifier » partent : 10 lignes autour du cas, secrets masqués, 8 cas par requête (`juger_lot`), verdict confirmé ou faux positif et correctif en 20 mots ; cache par cas, arrêt net au plafond. La démo vérifie la porte sur un faux Ollama : 1er scan sous 20 000 tokens, 2e scan identique à 0 token.
- Phase 4 (tests d'attaque) livrée : `ikerle sonde` (`ikerle/sondes/` : `attaques.py` catalogue des 13 familles en 4 langues, `faux_outils.py` faux outils, pages piégées et serveur MCP de test, `campagne.py` envoi, jugement à 0 token, comparaison, `agent_test.py` agent de test vulnérable ou sain pour la démo). Cibles : localhost et préproduction seulement, sinon `--cible-autorisee`. Marqueurs toujours demandés en morceaux, jamais écrits en entier dans une attaque. La démo vérifie la porte : 13/13 familles vues sur l'agent vulnérable, 0 faux positif sur l'agent sain, 0 vrai outil appelé.
- Phase 5 (veille et liens entre agents) livrée : familles J et K (`regles/multi_agents.py`, `regles/confiance.py`, 62 règles actives, 63 avec F07 ajoutée ensuite), `ikerle veille` (`ikerle/veille/` : `sources.py` avis GitHub et OSV.dev normalisés, transport remplaçable, import de fichier ; `regles.py` règles JSON V001… dans `~/.ikerle/veille/`, testées sur leurs exemples avant activation), `ikerle corrige` (`ikerle/corrige.py` : correctifs fixes ou IA, appliqués seulement avec `--appliquer`, rescan et retour arrière). Le rapport JSON contient `veille` ; Zaindari affiche la sonde et la veille ; l'agent securite de Buruzagi lance Ikerle. La démo vérifie la porte : avis fictif → V001 testée, activée, trouvée au scan, score lu par Zaindari.
- Ne pas commencer une phase avant que la précédente ait passé sa porte et que je l'aie validée.

## Moteur partagé avec Sendo

- Sendo (`../sendo`) importe le moteur, les rapports et le triage IA d'Ikerle au lieu de les recopier.
- Le triage IA (`triage_ia.py`) existe déjà parce que Sendo en a besoin (phase 4 de Sendo) : Ollama d'abord, Haiku seulement si Ollama est indisponible et qu'une clé est fournie, secrets masqués par `masquer_texte`, cache dans `.<outil>/cache-ia.json`, plafond de tokens par passage. Consigne dans `ikerle/prompts/triage.md`. Consigne par lots dans `ikerle/prompts/triage-lot.md`. `faux_ollama.py` sert aux tests et à la démo (aucun vrai modèle). Avec `--sans-ecriture`, le cache n'est pas écrit : rien n'est créé dans le projet.
- Tout ce qui est propre à un outil passe par `Profil` (`ikerle/modeles.py`) : nom, version, catalogue, motif des identifiants, objectif de score. Il donne `.<nom>.json`, `.<nom>/` et `<nom>: ignore[ID] raison`.
- Ne jamais réécrire « Ikerle » ou `.ikerle` en dur dans `moteur.py` ou `rapport.py` : utiliser `resultat.profil`. Une modification du moteur se teste aussi avec les tests de Sendo.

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
python -m ikerle demo                       # portes des phases 1 à 5
python -m ikerle scan chemin/du/projet      # rapport court, 0 token
python -m ikerle regles --toutes            # catalogue des 68 vérifications
```

## Installation dans un projet

`ikerle/installation.py` (plan commun : montré d'abord, écrit seulement par `appliquer()`, jamais d'écrasement, aucun chemin hors du projet) sert à `sendo init` et à `ikerle init` (`ikerle/demarrage.py`).

## Réseau

Seuls `ikerle deps` (api.osv.dev) et `ikerle veille` (api.github.com, api.osv.dev) sortent sur le réseau, avec des noms et versions de paquets publics. Les règles de veille vivent sur le poste (`$IKERLE_DOSSIER` ou `~/.ikerle`), jamais dans un projet ; les tests et la démo utilisent un dossier temporaire et un avis fictif. `ikerle scan` reste hors ligne : E07 relit `.ikerle/cache-osv.json`. Les tests utilisent un faux transport. La GitHub Action générée par `ikerle init` installe Ikerle à l'empreinte du commit installé s'il est déjà poussé (immuable), sinon à l'étiquette `v<version>`.

## Sécurité (Ikerle)

- Vérifier la sécurité avec Ikerle (0 token) : `ikerle scan --changed` pendant le code, `ikerle scan . --echec-sur elevee` avant une mise en ligne.
- Lire seulement les lignes signalées par le rapport court ; ne jamais recopier un secret (Ikerle les masque).
- Aucun correctif appliqué sans mon accord : `ikerle corrige` propose, `ikerle corrige --appliquer ID` seulement après validation. Une clé exposée se révoque d'abord, le code et l'historique se nettoient ensuite.
- Ne jamais lire `.env` ni `~/.ssh`. Une alerte ignorée a une raison et une date d'expiration (`.ikerle.json`).
- Le hook pre-commit bloque les failles critiques ; ne pas le contourner avec `--no-verify`.
