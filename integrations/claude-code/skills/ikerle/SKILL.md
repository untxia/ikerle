---
name: ikerle
description: Vérifie la sécurité d'un agent IA ou d'un projet logiciel avec Ikerle (0 token). À utiliser quand on demande « vérifie la sécurité », « scanne l'agent », « audit sécurité », « y a-t-il des failles », ou avant une mise en ligne.
---

# Ikerle, chercheur en sécurité

Ikerle analyse le projet sans IA et rend une ligne par faille. Ne lis jamais tout le dépôt : ouvre seulement les lignes signalées.

## Choisir la commande

| Demande | Commande |
| --- | --- |
| « vérifie la sécurité », pendant le code | `ikerle scan --changed` |
| audit complet, avant mise en ligne | `ikerle scan . --echec-sur elevee` |
| rapport à lire ou à partager | `ikerle scan . --format markdown --sortie .ikerle/rapport.md` |
| failles connues des dépendances | `ikerle deps .` (réseau : OSV.dev ; `--hors-ligne` sinon) |
| installer Ikerle dans un projet | `ikerle init .` (montre le plan) ; `--appliquer` seulement après l'accord de l'utilisateur |
| un serveur MCP a changé (E02) et l'utilisateur a relu le changement | `ikerle scan . --approuver-mcp` |
| trancher les cas « à vérifier » avec l'IA, à coût plafonné | `ikerle scan . --ia ollama --budget 20000` (`--ia haiku` seulement si l'utilisateur l'accepte : payant) |
| « attaque mon agent », tests d'attaque sur l'agent local ou de préproduction | `ikerle sonde --url http://localhost:3000/api/chat --temoin-prompt <témoin>` (jamais une cible distante sans l'accord écrit du client) |
| « corrige les failles », préparer les correctifs | `ikerle corrige .` (montre explication, patch et preuve) ; `ikerle corrige --appliquer ID` seulement après l'accord de l'utilisateur |
| veille mensuelle, nouvelles menaces sur les paquets IA et MCP | `ikerle veille` (réseau) ou `ikerle veille --importer avis.json` ; `ikerle veille --activer V001` seulement après accord |
| liste des vérifications | `ikerle regles` |
| montrer ce qu'Ikerle détecte | `ikerle demo` |

Si `ikerle` n'est pas installé, utiliser `python -m ikerle` depuis le dépôt Ikerle, ou `pip install -e <chemin vers ikerle>`.

## Après le scan

1. Lis le rapport court. Chaque ligne : `GRAVITÉ ID fichier:ligne faille → correctif`.
2. Pour chaque faille, ouvre seulement `fichier:ligne` (quelques lignes autour), explique la faille en une phrase et propose le correctif.
3. **Ne modifie aucun fichier sans l'accord explicite de l'utilisateur.** Ikerle détecte et propose ; l'utilisateur valide.
4. Une clé exposée (A01, A02, A03) : dire d'abord de la révoquer et la régénérer, puis seulement de nettoyer le code et l'historique git.
5. Les lignes `[à vérifier]` sont des heuristiques : confirme en lisant le code avant de conclure.
6. Une alerte justifiée s'ignore avec `# ikerle: ignore[ID] raison` sur la ligne, ou dans `.ikerle.json` avec une date d'expiration.
7. Après un correctif accepté, préfère `ikerle corrige --appliquer ID` : il rescanne et remet le fichier en l'état si la faille reste. Lance ensuite les tests du projet.
8. Si le rapport rappelle la veille (plus d'un mois), propose `ikerle veille` à l'utilisateur.

Ne jamais recopier un secret dans la conversation : Ikerle les masque déjà (`sk-ant-…a4f2`).
