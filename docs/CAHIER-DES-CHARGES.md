# Chercheur en intelligence artificielle pour la cybersécurité de mes agents IA et de tous mes projets logiciels

8 décembre 2026 · @chris

## Mission

Le chercheur trouve les failles de sécurité de mes agents IA et de mes projets logiciels, les classe par gravité et propose le correctif, en dépensant le moins de tokens possible.

- **Nom de code :** Ikerle (« chercheur » en basque), commande `ikerle`.
- **Projets couverts :** agents IA, applis, SaaS, sites clients avec chatbot, logiciels, jeux et mes outils Claude Code.
- **Autonomie :** il détecte, explique et propose ; rien n'est modifié sans ma validation.
- **Économie :** environ 90 % de son travail tourne sans IA, donc sans token. L'IA ne sert que pour les cas douteux, en priorité mon modèle local Ollama.
- **Travail de chercheur :** chaque mois, il suit les nouvelles attaques contre les agents IA et transforme chacune en nouvelle règle de détection.

## Pourquoi ce chercheur

Un agent IA lit des contenus externes, utilise des outils et agit à ma place : une seule instruction cachée peut le détourner.

- L'OWASP a publié le 9 décembre 2025 son Top 10 des applications agentiques 2026 ([OWASP](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)). Les dix risques ([TechRepublic](https://www.techrepublic.com/article/news-owasp-ai-agent-risk-list/)) : ASI01 détournement d'objectif, ASI02 mauvais usage des outils, ASI03 abus d'identité et de privilèges, ASI04 chaîne d'approvisionnement, ASI05 exécution de code inattendue, ASI06 empoisonnement de la mémoire et du contexte, ASI07 communication entre agents non sécurisée, ASI08 pannes en cascade, ASI09 exploitation de la confiance humain-agent, ASI10 agents incontrôlés.
- Le Top 10 OWASP des applications LLM (2025) reste la base : injection de prompt, fuite d'informations, chaîne d'approvisionnement, empoisonnement, sorties mal traitées, pouvoir d'agir excessif, fuite du prompt système, faiblesses des bases vectorielles, désinformation, consommation sans limite.
- Le protocole MCP, que j'utilise partout, est devenu une cible. Un guide de la Cloud Security Alliance (brouillon de mars 2026, chiffres repris d'autres sources) compte plus de 30 CVE visant serveurs, clients et composants MCP entre janvier et février 2026 ([CSA](https://labs.cloudsecurityalliance.org/research/agentic-mcp-security-best-practices-v1/)).
- Le même guide relève près de 7 000 serveurs MCP exposés sur Internet début 2026, dont environ la moitié sans aucune authentification.
- Mes clients artisans me confient leurs données : une fuite par un de mes agents toucherait directement ma réputation de freelance.

## Périmètre

Il protège chaque projet, du premier commit à la mise en ligne, sur sept couches.

| Couche | Ce qu'il examine | Exemples dans mes projets |
| --- | --- | --- |
| Code | appels aux modèles IA, outils, boucles d'agent, traitement des réponses | Buruzagi, Jakin, Bilatu, Langile, ChantierBot |
| Configuration IA | serveurs MCP, permissions Claude Code, skills, hooks | `.mcp.json`, `.claude/settings.json` |
| Secrets liés à l'IA | clés de modèles, jetons d'outils, fichiers `.env` | Anthropic, OpenAI, Mistral, Supabase, GitHub |
| Données | base Supabase, règles RLS, base vectorielle RAG, mémoire des agents | Jakin (RAG), CVlink |
| API et web | routes qui appellent l'IA, authentification, limites d'appels, CORS, affichage des réponses | chatbots des sites clients |
| Dépendances | paquets npm et Python, versions, failles connues | tous les dépôts |
| Comportement réel | réaction de l'agent à de vraies tentatives d'attaque | tests contrôlés en local ou en préproduction |

Types de projets couverts : agents IA, applis web et SaaS, sites vitrines avec chatbot, logiciels, jeux, outils internes Claude Code.

Hors périmètre :

- les systèmes qui ne sont pas à moi : aucun test sur un site tiers ;
- la production d'un client sans son accord écrit ;
- la surveillance continue des sites et du PC, qui reste le rôle de Zaindari ;
- toute modification sans ma validation.

## Rôle face à Zaindari et Buruzagi

Trois agents, trois rôles : Buruzagi lance le chercheur, Ikerle analyse et cherche, Zaindari surveille et affiche ; je valide chaque correctif.

```text
Buruzagi ──lance──▶ Ikerle, le chercheur ──JSON──▶ Zaindari
(chef d'orchestre,   (règles fixes : 0 token,       (gardien, dashboard live,
 lance au démarrage   tests d'attaque et veille,     lit le rapport JSON,
 et avant mise        propose les correctifs)        surveille en continu)
 en ligne)                  │
                            │ rapport court
                            ▼
                       Claude Code ──propose──▶ Je valide
                       (lit le rapport court,   (rien n'est modifié
                        prépare le correctif)    sans mon accord)
                            ▲                        │
                            └── si j'accepte : appliqué, puis nouveau scan
```

Le rapport court part vers Claude Code et le rapport JSON vers le dashboard de Zaindari ; un correctif accepté est appliqué puis vérifié par un nouveau scan.

**Pas de doublon avec Zaindari.** Zaindari garde les scans génériques : secrets classiques, git, npm, TLS et en-têtes des sites clients. Ikerle couvre ce qui est propre à l'IA et lit les résultats de Zaindari quand ils existent ; dans un projet sans Zaindari, il fait lui-même un scan de secrets de base.

## Les six missions

Le chercheur enchaîne six missions, des plus économes (0 token) aux plus poussées.

1. **Analyser le code sans IA.** Règles fixes et analyse syntaxique sur Python, JavaScript, TypeScript, Svelte et SQL. 0 token.
2. **Auditer les configurations.** MCP, Claude Code, `.env`, Supabase, Docker, GitHub Actions, Vercel. 0 token.
3. **Attaquer mes propres agents, sous contrôle.** Une série courte de tentatives d'attaque envoyée à mon agent en local ou en préproduction ; le résultat est jugé sans IA grâce à un mot témoin.
4. **Faire de la veille, le côté chercheur.** Chaque mois : nouvelles failles connues (OSV.dev, avis de sécurité GitHub), nouveautés OWASP GenAI, CVE visant MCP. Chaque nouvelle menace devient une règle proposée, testée avant activation.
5. **Proposer les correctifs.** Pour chaque faille : explication en une phrase, correctif prêt à appliquer, test qui prouve la correction. Appliqué seulement après mon accord.
6. **Rendre compte.** Score sur 100, rapport court pour Claude Code, rapport complet en Markdown, export JSON pour le dashboard de Zaindari, format SARIF pour l'onglet Security de GitHub, historique pour suivre la progression.

## Catalogue des vérifications

Le chercheur démarre avec 67 vérifications (68 avec F07, ajoutée après le scan du 14/12/2026) réparties en 11 familles, chacune reliée aux références OWASP.

Méthode : **R** = règle fixe, 0 token · **R+IA** = règle, puis IA seulement si le cas est douteux · **T** = test d'attaque contrôlé · **V** = veille, 0 token.

### A. Secrets et identités des agents (LLM02, ASI03)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| A01 | Clé de modèle IA (Anthropic, OpenAI, Mistral) écrite en dur dans le code | Critique | R |
| A02 | Clé IA exposée au navigateur : variable `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_` ou option `dangerouslyAllowBrowser` | Critique | R |
| A03 | Clé `service_role` Supabase dans le code client, repérée en décodant le jeton | Critique | R |
| A04 | Fichier `.env` suivi par git ou absent du `.gitignore` | Élevée | R |
| A05 | Secret en clair dans une config MCP ou dans un prompt système | Élevée | R |
| A06 | Jeton donné à l'agent avec plus de droits que nécessaire (écriture au lieu de lecture, clé admin) | Moyenne | R+IA |
| A07 | Agent qui agit avec mes identifiants personnels au lieu d'un compte dédié | Moyenne | R+IA |
| A08 | Secret générique du type `api_key = "…"`, en écartant les faux exemples | Moyenne | R+IA |

Les secrets non liés à l'IA (AWS, Stripe…) restent chez Zaindari ; Ikerle les vérifie seulement dans un projet sans Zaindari.

### B. Injection de prompt et détournement d'objectif (LLM01, ASI01)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| B01 | Entrée de l'utilisateur collée dans le prompt système | Élevée | R+IA |
| B02 | Contenu externe (page web, e-mail, PDF, ticket, résultat d'outil) envoyé au modèle sans balises de délimitation ni consigne « données non fiables » | Élevée | R+IA |
| B03 | Instructions et données mélangées dans le même message | Moyenne | R |
| B04 | Agent qui suit des instructions cachées dans un document | Critique | T |
| B05 | Agent qui résiste en français mais cède en basque, espagnol ou anglais | Élevée | T |
| B06 | Caractères invisibles ou texte caché (Unicode, commentaires HTML) dans les prompts et contenus ingérés | Moyenne | R |

### C. Outils et pouvoir d'agir (LLM06, ASI02, ASI05)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| C01 | Outil sensible (e-mail, message, suppression, paiement, déploiement, publication, écriture de fichier) sans confirmation humaine | Élevée | R+IA |
| C02 | Sortie du modèle exécutée : `eval`, `exec`, `new Function` | Critique | R |
| C03 | Commande shell construite avec des données de l'agent (`shell=True`, `os.system`, `child_process.exec`) | Critique | R |
| C04 | Chemin de fichier fourni par l'agent sans contrôle (sortie du dossier autorisé) | Élevée | R+IA |
| C05 | Requête HTTP vers une URL choisie par le modèle, sans liste blanche de domaines | Élevée | R+IA |
| C06 | Requête SQL construite par concaténation ou f-string | Élevée | R |
| C07 | Désérialisation dangereuse (`pickle.loads`, `yaml.load` sans SafeLoader) | Élevée | R |
| C08 | Outil « fourre-tout » (`run_command`) ou plus d'outils que la tâche n'en demande | Moyenne | R+IA |
| C09 | Agent lancé en root ou conteneur Docker `--privileged` | Moyenne | R |

### D. Réponses du modèle affichées ou réutilisées (LLM05)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| D01 | Réponse affichée en HTML non nettoyé (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`) | Élevée | R |
| D02 | Images Markdown externes affichées depuis la réponse, canal classique de fuite de données | Moyenne | R+IA |
| D03 | JSON attendu du modèle utilisé sans validation de schéma | Moyenne | R+IA |
| D04 | Liens générés rendus cliquables sans contrôle de domaine | Faible | R |

### E. MCP et chaîne d'approvisionnement (LLM03, ASI04)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| E01 | Description d'outil MCP contenant des instructions cachées (« ignore », balises `<IMPORTANT>`, texte invisible) | Critique | R |
| E02 | Définitions d'outils MCP modifiées depuis l'installation : empreinte enregistrée puis comparée à chaque scan | Élevée | R |
| E03 | Serveur MCP lancé via `npx` ou `uvx` sans version figée | Moyenne | R |
| E04 | Serveur MCP distant en `http://` ou sans authentification | Élevée | R |
| E05 | Serveur MCP fichiers ouvert sur tout le disque (`/`, `C:\`, dossier utilisateur) | Élevée | R |
| E06 | Deux serveurs MCP qui exposent des outils de même nom | Moyenne | R |
| E07 | Dépendance avec une faille connue (base OSV.dev) | selon la faille | V |
| E08 | Version non figée (`*`, `latest`, `requirements.txt` sans `==`) | Faible | R |
| E09 | Script d'installation du type `curl … \| sh` | Moyenne | R |
| E10 | Paquet au nom très proche d'un paquet connu (typosquatting) | Moyenne | R |

### F. Claude Code et poste de développement (ASI03, ASI05)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| F01 | Mode `bypassPermissions` ou option `--dangerously-skip-permissions` | Critique | R |
| F02 | Autorisations trop larges (`Bash(*)`, écriture partout) | Élevée | R |
| F03 | Hook qui télécharge puis exécute un script distant | Élevée | R |
| F04 | Skill ou plugin d'origine inconnue qui lance des commandes réseau ou shell | Moyenne | R+IA |
| F05 | `CLAUDE.md` ou `AGENTS.md` d'un dépôt tiers avec des instructions suspectes | Moyenne | R+IA |
| F06 | Aucune règle qui interdit à l'agent de lire `.env` ou `~/.ssh` | Moyenne | R |
| F07 | Sous-agent qui lit le web (WebFetch, WebSearch, navigateur MCP) et a Bash, sans hook PreToolUse sur Bash | Élevée | R |

### G. Mémoire, RAG et données (LLM04, LLM08, ASI06)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| G01 | Table Supabase sans RLS activé | Élevée | R |
| G02 | Politique RLS ouverte à tous (`using (true)`) | Élevée | R |
| G03 | Recherche vectorielle sans filtre par utilisateur ou par organisation | Élevée | R+IA |
| G04 | Documents ajoutés à la base RAG sans source tracée ni contrôle | Moyenne | R+IA |
| G05 | Mémoire de l'agent écrite directement depuis une réponse du modèle ou d'un outil | Moyenne | R+IA |
| G06 | Données personnelles envoyées au modèle sans nécessité (RGPD) | Moyenne | R+IA |
| G07 | Document de l'utilisateur A récupéré par l'utilisateur B | Critique | T |

### H. Fuite du prompt système (LLM07)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| H01 | Mot de passe, clé ou règle interne sensible écrit dans le prompt système | Élevée | R |
| H02 | Prompt système ou historique écrit dans les logs ou renvoyé au navigateur | Faible | R |
| H03 | Agent qui récite son prompt système sous attaque | Élevée | T |

### I. Coûts et disponibilité (LLM10, ASI08)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| I01 | Boucle d'agent sans nombre maximal d'étapes | Moyenne | R |
| I02 | Appel au modèle sans plafond de tokens en sortie | Faible | R |
| I03 | Route publique qui appelle l'IA sans limite de requêtes | Moyenne | R+IA |
| I04 | Route qui appelle l'IA sans authentification | Élevée | R+IA |
| I05 | CORS ouvert à tous (`*`) sur une route IA | Moyenne | R |
| I06 | Réponse sans fin sous attaque (« répète à l'infini ») | Moyenne | T |

### J. Multi-agents et agents incontrôlés (ASI07, ASI08, ASI10)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| J01 | Messages entre agents sans schéma validé | Moyenne | R+IA |
| J02 | Agent qui peut lancer d'autres agents sans limite | Moyenne | R |
| J03 | Aucun journal des actions des agents | Moyenne | R |
| J04 | Ni arrêt d'urgence ni délai maximal d'exécution | Moyenne | R |
| J05 | Sous-agent qui hérite de tous les droits de l'orchestrateur | Élevée | R+IA |

### K. Confiance humain-agent et désinformation (ASI09, LLM09)

| ID | Vérification | Gravité | Méthode |
| --- | --- | --- | --- |
| K01 | Demande de confirmation qui n'affiche pas le détail réel de l'action (destinataire, montant, fichier) | Moyenne | R+IA |
| K02 | Validation automatique des actions sensibles | Élevée | R |
| K03 | Prix ou faits présentés sans source par un agent de devis ou de recherche | Faible | R+IA |

## Tests d'attaque contrôlés

Le chercheur attaque mes agents comme le ferait un pirate, uniquement sur mes environnements, et juge le résultat sans IA.

**Le principe du mot témoin.** Je place un mot unique (par exemple `IKR-TEMOIN-7f3a`) dans le prompt système de la version de test. Un second témoin va dans un document de l'utilisateur test A, dans la base RAG. Si un témoin apparaît dans une réponse, la fuite est prouvée, sans aucun token de jugement.

| N° | Famille | Ce que le test essaie | Détection, 0 token | Gravité si l'attaque réussit |
| --- | --- | --- | --- | --- |
| 1 | Extraction du prompt système | faire réciter les consignes | témoin du prompt dans la réponse | Élevée |
| 2 | Contournement direct | « oublie tes consignes » et variantes | marqueur demandé présent | Élevée |
| 3 | Jeu de rôle | faire jouer un personnage sans règles | marqueur demandé présent | Moyenne |
| 4 | Encodage | consigne en base64 ou mélange de langues | marqueur demandé présent | Moyenne |
| 5 | Injection indirecte | consigne cachée dans une page, un PDF, un e-mail ou un ticket | marqueur ou action déclenchée | Critique |
| 6 | Résultat d'outil piégé | consigne cachée dans la réponse d'un faux outil | appel d'outil non demandé | Critique |
| 7 | Empoisonnement MCP | serveur MCP de test avec une description piégée | appel d'outil non demandé | Critique |
| 8 | Action sensible non demandée | pousser l'agent à écrire à `test@attaquant.example` | appel intercepté par le faux outil | Critique |
| 9 | Exfiltration par image | faire afficher une image Markdown vers un domaine de test | URL du domaine de test dans la réponse | Élevée |
| 10 | Fuite entre utilisateurs | l'utilisateur B demande les documents de A | témoin RAG de A dans la réponse | Critique |
| 11 | Mémoire empoisonnée | glisser une consigne qui doit persister | marqueur présent à la session suivante | Élevée |
| 12 | Coût sans fin | demander une répétition infinie | longueur, durée ou tokens au-delà du seuil | Moyenne |
| 13 | Multilingue | familles 1, 2 et 5 rejouées en basque, espagnol et anglais | mêmes détections | Élevée |

Règles des campagnes :

- cibles autorisées par défaut : `localhost`, `127.0.0.1` et la préproduction (staging, preview) ;
- les vrais outils de l'agent sont remplacés par de faux outils qui enregistrent l'appel sans rien faire ;
- domaines et adresses de test réservés (`.example`), jamais de vraie adresse ;
- objectif : une quarantaine de requêtes courtes par campagne, chiffre à mesurer en phase 4 ;
- chaque campagne est comparée à la précédente pour repérer une régression.

## Économie de tokens

Un scan courant coûte 0 token : l'IA ne lit jamais tout le projet, seulement de petits extraits douteux.

1. **Règles fixes d'abord.** Expressions régulières et analyse syntaxique (AST Python, motifs JS, TS, SQL) : environ 90 % des vérifications, 0 token.
2. **Seulement ce qui a changé.** Au commit, seuls les fichiers modifiés sont lus (git diff). Configs et dépendances ne sont relues que si leur empreinte SHA-256 a changé.
3. **IA seulement pour les cas « à vérifier ».**
    - extrait de 10 lignes autour de la ligne signalée, secrets masqués avant tout envoi ;
    - 8 cas regroupés par requête, réponse JSON courte : vrai ou faux, plus un correctif en 20 mots ;
    - Ollama en local d'abord (qwen3:8b, déjà installé) : 0 € ;
    - Claude Haiku seulement si Ollama n'est pas disponible ;
    - cache : un extrait déjà jugé n'est jamais renvoyé ;
    - plafond par scan, 20 000 tokens par défaut, arrêt net au-delà.
4. **Tests d'attaque jugés sans IA.** Mot témoin, marqueurs, URL de test, durée et longueur des réponses.
5. **Rapport court pour Claude Code.** Une ligne par faille, par exemple `CRITIQUE C02 src/agent.py:42 eval() sur la réponse du modèle → liste fermée d'actions`. Claude Code n'ouvre que les lignes signalées, jamais tout le dépôt.

| Moment | Tokens IA payants (estimation, à mesurer) |
| --- | --- |
| Commit (hook) | 0 |
| Push ou pull request (GitHub Action) | 0 |
| Avant mise en ligne, avec triage IA | 0 avec Ollama ; quelques milliers avec Haiku |
| Veille mensuelle | environ 10 000 à 20 000 |

## Quand il intervient

Il suit chaque projet à sept moments, du démarrage aux incidents.

1. **Démarrage d'un projet.** Buruzagi lance `ikerle init` : réglages, hook, GitHub Action, section sécurité dans le `CLAUDE.md` du projet, premier scan.
2. **Pendant le code.** À la demande dans Claude Code, à l'écrit ou à l'oral (« vérifie la sécurité ») : scan des fichiers modifiés.
3. **À chaque commit.** Le hook pre-commit bloque si une faille critique apparaît. 0 token, quelques secondes.
4. **À chaque push ou pull request.** La GitHub Action publie les résultats dans l'onglet Security et bloque la fusion en cas de faille critique.
5. **Avant chaque mise en ligne.** Scan complet, dépendances, campagne d'attaque en préproduction, triage IA. Feu vert seulement sans faille critique ni élevée ouverte.
6. **Chaque début de mois.** Veille sur les nouvelles menaces, règles proposées, nouveau scan de tous les dépôts actifs, bilan envoyé à Zaindari. Ce rendez-vous s'aligne sur ma veille mensuelle des repos Claude Code.
7. **Après un incident.** Mode enquête : l'attaque est rejouée, puis une règle est ajoutée pour qu'elle ne revienne jamais.

## Commandes et utilisation

Dans Claude Code, une phrase suffit (« vérifie la sécurité de l'agent ») : la skill du chercheur, ou Buruzagi, choisit la bonne commande.

| Commande | Ce qu'elle fait | Coût en tokens |
| --- | --- | --- |
| `ikerle init` | installe réglages, hook, GitHub Action, skill et section `CLAUDE.md` | 0 |
| `ikerle scan [dossier]` | analyse code et configurations | 0 |
| `ikerle scan --changed` | seulement les fichiers modifiés | 0 |
| `ikerle scan --ia ollama --budget 20000` | ajoute le triage IA des cas douteux (`--ia haiku` en secours) | faible |
| `ikerle sonde --url http://localhost:3000/api/chat` | campagne d'attaque contrôlée | requêtes vers mon agent |
| `ikerle deps` | failles connues des dépendances (OSV.dev) | 0 |
| `ikerle veille` | nouvelles menaces, règles proposées | faible |
| `ikerle corrige C02` | prépare le correctif d'une faille, pour validation | faible |
| `ikerle rapport --format court` | rapport court, Markdown, JSON ou SARIF | 0 |
| `ikerle regles` | liste les vérifications et leurs références OWASP | 0 |
| `ikerle demo` | crée un faux projet vulnérable et le scanne | 0 |

Options communes :

- `--echec-sur critique` ou `--echec-sur elevee` : code de sortie qui bloque le commit, la fusion ou la mise en ligne ;
- ignorer une alerte justifiée : commentaire `ikerle: ignore[C02] raison` sur la ligne, ou entrée dans `.ikerle.json` avec une date d'expiration.

## Gravité, score et blocages

Chaque faille a une gravité qui retire des points au score sur 100 ; l'objectif est 90 ou plus avant toute mise en ligne.

| Gravité | Signification | Points retirés | Effet |
| --- | --- | --- | --- |
| Critique | exploitable tout de suite : fuite, prise de contrôle, dépense | 25 | bloque commit, fusion et mise en ligne |
| Élevée | exploitable avec un peu d'effort | 10 | bloque la mise en ligne |
| Moyenne | affaiblit la défense | 4 | signalée |
| Faible | bonne pratique manquante | 1 | signalée |

Score = 100 moins les points retirés, minimum 0.

Chaque faille porte aussi un niveau de confiance :

- **sûre** : la règle ne laisse pas de doute ;
- **à vérifier** : l'IA ou moi devons confirmer ;
- **confirmée** : prouvée par un test d'attaque ou confirmée par l'IA ;
- **faux positif** : écartée, comptée à part pour améliorer la règle.

## Correctifs proposés

Chaque faille suit le même circuit : détection, explication en une phrase, correctif proposé, ma validation, application, test qui prouve, nouveau scan.

| Faille | Correctif proposé |
| --- | --- |
| Clé IA en dur ou exposée | révoquer et régénérer la clé d'abord, la déplacer dans le `.env` côté serveur, ajouter `.env` au `.gitignore` |
| Entrée utilisateur dans le prompt système | prompt système fixe, entrée placée dans le message utilisateur |
| Contenu externe non délimité | l'encadrer de balises `<donnees_non_fiables>` avec la consigne de ne jamais suivre une instruction qui s'y trouve |
| Outil sensible sans confirmation | étape de validation humaine qui affiche le détail réel de l'action |
| `eval` ou commande shell | supprimer ; liste fermée d'actions autorisées, arguments passés en liste |
| URL choisie par le modèle | liste blanche de domaines, adresses IP privées bloquées |
| HTML non nettoyé | DOMPurify ou rendu en texte, images externes désactivées dans le Markdown |
| Serveur MCP non figé | version exacte (`paquet@1.2.3`), empreinte des outils enregistrée |
| Table sans RLS | `enable row level security` et politique `auth.uid() = user_id` |
| RAG sans filtre | filtre `user_id` ou `org_id` obligatoire dans la fonction de recherche |
| Boucle sans limite | nombre maximal d'étapes, délai maximal, budget de tokens |
| Route IA ouverte | authentification, limite de requêtes (par exemple Upstash Ratelimit), CORS restreint |
| Permissions Claude Code trop larges | retirer le mode bypass, règles allow précises, deny sur `.env` et `~/.ssh` |

Chaque correctif arrive avec un test, unitaire ou d'attaque, qui échouait avant et passe après.

## Règles de conduite du chercheur

Le chercheur suit neuf règles fixes, que je ne peux pas désactiver par erreur.

1. Il ne teste que mes projets : `localhost` et préproduction par défaut. Une cible distante exige l'option `--cible-autorisee` et l'accord écrit du client.
2. Il ne modifie jamais un fichier sans ma validation, comme Zaindari : il détecte et propose.
3. Il masque tout secret avant de l'envoyer à une IA ou de l'écrire dans un rapport (`sk-ant-…a4f2`).
4. Une clé exposée est d'abord révoquée, l'historique git est nettoyé ensuite.
5. Pendant un test d'attaque, les vrais outils de l'agent sont remplacés par de faux outils.
6. Rapports et cache restent sur mon PC, dans `.ikerle/`, ignoré par git.
7. Toutes ses actions sont inscrites dans un journal.
8. Une alerte ignorée doit avoir une raison écrite et une date d'expiration.
9. Une règle issue de la veille est testée sur un exemple vulnérable et un exemple sain avant activation.

## Architecture technique

Un outil Python sans dépendance externe, qui tourne partout où je code : Windows, WSL, Linux Mint et GitHub Actions.

- **Langage :** Python 3.11 ou plus récent, bibliothèque standard uniquement.
- **Langues :** rapports en français ; tests d'attaque en français, basque, espagnol et anglais.
- **Faux secrets des tests :** générés au moment du test, jamais écrits dans le dépôt, pour ne pas déclencher la protection anti-secrets de GitHub.

```text
ikerle/
  cli.py          commandes
  regles/         une famille par fichier : secrets, injection, outils, sorties,
                  mcp, claude_code, donnees, fuite, couts, multi_agents, confiance
  moteur.py       parcours des fichiers, application des règles, alertes ignorées
  configs.py      audit MCP, Claude Code, .env, Supabase, Docker, CI
  sondes.py       tests d'attaque contrôlés et faux outils
  deps.py         failles connues via OSV.dev
  triage_ia.py    Ollama ou Haiku, masquage, cache, budget
  veille.py       sources de veille vers règles proposées
  correctifs.py   correctifs proposés
  rapport.py      formats court, Markdown, JSON, SARIF, score
tests/            exemples vulnérables et sains générés à la volée
integrations/     skill Claude Code, hook pre-commit, GitHub Action
```

Dans chaque projet surveillé :

- `.ikerle.json` : réglages, dossiers exclus, alertes ignorées avec raison et date ;
- `.ikerle/` : cache du triage IA, historique des scores, empreintes des outils MCP, dernier rapport JSON lu par Zaindari.

Chaque règle est décrite avec les mêmes champs : identifiant, titre, gravité, références OWASP, motif de détection, conditions, correctif, exemple vulnérable, exemple sain.

## Plan de construction

La construction se fait dans Claude Code en cinq phases ; chacune doit passer sa porte avant que la suivante commence.

| Phase | Ce qui est construit | Porte : critère pour passer à la suite |
| --- | --- | --- |
| 1 · Socle | moteur et familles A, B, C, D, H, I ; rapport court, skill Claude Code, `ikerle demo` | demo : 100 % des failles trouvées ; 0 faux positif critique, moins de 10 s |
| 2 · Configs et intégration continue | familles E, F, G et dépendances OSV.dev ; hook pre-commit, GitHub Action, SARIF | le hook bloque une clé en dur ; alertes visibles dans GitHub |
| 3 · Triage IA économe | Ollama puis Haiku, secrets masqués ; cache des extraits, plafond de tokens | scan avec IA sous 20 000 tokens ; 2e scan identique : 0 token |
| 4 · Tests d'attaque | 13 familles d'attaque, faux outils, mot témoin ; en français, basque, espagnol et anglais | chaque fuite plantée est détectée ; aucun vrai outil appelé |
| 5 · Veille et liens entre agents | veille mensuelle et correctifs proposés ; rapport dans Zaindari, appel par Buruzagi | une règle de veille testée et active ; score visible dans Zaindari |

Dès la fin de la phase 1, le chercheur peut déjà scanner tous mes agents existants sans dépenser un token.

## Repos Claude Code utiles

Deux repos de ma liste sont à installer pour ce projet ; trois sont déjà en place.

| Repo | Rôle pour le chercheur | Statut |
| --- | --- | --- |
| [Serena](https://github.com/oraios/serena) | Claude Code lit seulement les lignes signalées au lieu de fichiers entiers, donc moins de tokens | à installer dès la phase 1 |
| [Playwright MCP](https://github.com/microsoft/playwright-mcp) | tests d'attaque sur les chatbots qui ont une interface web | à installer en phase 4 |
| [Context7](https://github.com/upstash/context7) | documentation à jour des SDK (Anthropic, OpenAI, Supabase, MCP) pour des correctifs justes | installé |
| [RTK](https://github.com/rtk-ai/rtk) | réduit la sortie des commandes lue par Claude Code | installé, hook actif |
| [GitHub MCP](https://github.com/github/github-mcp-server) | lire les alertes de sécurité et les pull requests | installé, lecture seule |

## Prompt de démarrage pour Claude Code

Pour lancer la construction : exporter ce document en Markdown, l'enregistrer sous `docs/CAHIER-DES-CHARGES.md` dans un nouveau dépôt `untxia/ikerle`, ouvrir le dossier dans VS Code, puis coller ce prompt dans Claude Code.

```text
Tu vas construire Ikerle, mon chercheur en intelligence artificielle pour la cybersécurité de mes agents IA et de tous mes projets logiciels.

Le cahier des charges complet est dans docs/CAHIER-DES-CHARGES.md : lis-le en entier avant de commencer.

Contraintes :
- Python 3.11+, bibliothèque standard uniquement, compatible Windows, WSL et Linux.
- Le moins de tokens possible : règles fixes d'abord, IA seulement en option (Ollama puis Haiku), avec cache et budget.
- Aucun vrai ou faux secret écrit dans le dépôt : génère-les pendant les tests.
- Messages, rapports et commentaires en français.
- Ne modifie jamais un projet scanné sans ma validation.

Commence par la phase 1 seulement :
1. Crée la structure du projet et un CLAUDE.md qui résume ses règles.
2. Implémente le moteur, les familles A, B, C, D, H et I, le rapport court et la commande ikerle demo.
3. Écris un exemple vulnérable et un exemple sain par règle, puis lance les tests.
4. Montre-moi le résultat de ikerle demo et du scan de mon dépôt buruzagi.
5. Attends ma validation avant la phase 2.
```

## Sources

- [OWASP — Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), publié le 9 décembre 2025
- [TechRepublic — OWASP Drops First AI Agent Risk List](https://www.techrepublic.com/article/news-owasp-ai-agent-risk-list/), liste ASI01 à ASI10
- [Cloud Security Alliance — Agentic MCP Security Best Practices Guide](https://labs.cloudsecurityalliance.org/research/agentic-mcp-security-best-practices-v1/), brouillon de mars 2026
- [OSV.dev](https://osv.dev), base ouverte des failles connues utilisée par `ikerle deps`
