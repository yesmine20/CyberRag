# Présentation du projet CTI-RAG

## Titre proposé

**Conception et déploiement d’un système de Cyber Threat Intelligence fondé sur le RAG**

Nom court : **CTI-RAG**

## L’idée du sujet en une phrase

Développer un assistant de Cyber Threat Intelligence qui recherche des informations dans des sources de sécurité fiables, puis aide l’analyste à obtenir une réponse synthétique, contextualisée et reliée à ses sources.

## Résumé oral

Les analystes en cybersécurité doivent rapprocher des informations provenant de plusieurs sources : vulnérabilités, avis de sécurité, techniques d’attaque et recommandations défensives. Ces informations sont dispersées et leur analyse peut prendre du temps.

Le projet vise à construire un système CTI basé sur la génération augmentée par récupération, ou RAG. Le système prépare une base de connaissances à partir de sources telles que MITRE ATT&CK, CISA KEV, les données CVE du NVD, les avis CISA et OWASP. Lorsqu’un utilisateur pose une question, le système doit retrouver les passages pertinents, les transmettre à un modèle de langage et produire une réponse fondée sur ces éléments, avec des références permettant de vérifier l’information.

Le projet avance d’abord sur la qualité des données et la recherche documentaire. L’objectif final est de proposer cette capacité au moyen d’une API sécurisée, avec une évaluation de la pertinence, du temps de réponse et de la fiabilité.

## Problème traité

Les informations CTI sont publiées dans des formats et des référentiels différents. Un analyste qui cherche à comprendre une vulnérabilité ou une technique d’attaque doit souvent consulter plusieurs ressources et relier lui-même les informations.

Une réponse produite uniquement par un modèle de langage peut aussi être incorrecte ou difficile à vérifier. Le projet utilise donc le RAG pour fournir au modèle des extraits issus du corpus au moment de la question et pour rattacher la réponse aux documents récupérés.

## Solution envisagée

Le système comporte deux traitements principaux :

1. **Préparer les connaissances** : collecter les sources, nettoyer les textes, conserver les informations structurées, créer des unités de sens puis des chunks, et calculer leurs embeddings.
2. **Répondre aux questions** : transformer la question en embedding, rechercher les chunks pertinents, fournir ces extraits au modèle de langage et retourner une réponse accompagnée de ses sources.

Le moteur de recherche vectorielle envisagé pour la version cible est **Qdrant**, car il permet d’associer des métadonnées aux vecteurs et de filtrer les recherches, par exemple par source ou identifiant CVE. FAISS a déjà servi à construire un premier index local et peut rester une référence de comparaison. Le choix final de Qdrant reste une décision d’architecture à confirmer avant son intégration.

## Architecture cible

```text
Sources CTI fiables
    ↓
Collecte, nettoyage et normalisation
    ↓
Documents structurés et métadonnées
    ↓
Unités de sens puis chunks
    ↓
Embeddings (modèle cible : BGE-M3)
    ↓
Moteur vectoriel (Qdrant envisagé)
    ↓
Recherche sémantique avec filtres CTI
    ↓
Modèle de langage + extraits retrouvés
    ↓
Réponse documentée via une API FastAPI sécurisée
```

Une intégration avec MISP pourra être étudiée selon le périmètre final et le temps disponible.

## Sources prévues dans le corpus

- **MITRE ATT&CK** : tactiques, techniques, groupes et logiciels associés aux comportements d’adversaires.
- **CISA KEV** : vulnérabilités que CISA recense comme exploitées.
- **NVD / CVE** : descriptions et informations structurées sur les vulnérabilités.
- **Avis CISA** : informations de menace et de remédiation, avec extraction CSAF structurée lorsqu’elle est disponible.
- **OWASP** : informations et recommandations liées à la sécurité applicative.

Les documents NIST au format PDF ont été mis de côté pour le moment, car leur extraction, notamment celle des tableaux, demande un traitement spécifique et n’est pas prioritaire pour le périmètre CTI actuel.

## Avancement vérifié ou rapporté

- Les scripts de collecte et d’assemblage du corpus sont présents.
- Le corpus a précédemment été validé avec **4 066 enregistrements**, sans erreur bloquante, mais avec des avertissements de qualité à surveiller.
- Le pipeline crée des unités et des chunks avec conservation de structures propres aux données CTI.
- Le dernier état rapporté comptait **4 196 unités** et **7 224 chunks**. La validation des chunks indiquait zéro erreur et des avertissements de textes identiques dans quelques groupes.
- Un index FAISS basé sur BGE-small a été vérifié : **7 224 vecteurs en 384 dimensions**, avec autant de lignes de métadonnées.
- BGE-M3 est le modèle d’embedding configuré. Une génération avec BGE-M3 a été lancée, mais sa réussite finale n’a pas encore été confirmée par une sortie complète et un nouveau manifeste.
- Le batch d’embedding est fixé à 16 dans le script ; ce paramètre reste à mesurer et à justifier sur la machine cible.

Les nombres ci-dessus décrivent les dernières sorties communiquées pendant le développement. Ils devront être actualisés après les prochaines exécutions du pipeline.

## Objectifs techniques

1. Finaliser un corpus CTI propre, traçable et reproductible.
2. Générer et valider les embeddings avec le modèle retenu.
3. Comparer une recherche FAISS de référence avec une base vectorielle adaptée au service, notamment Qdrant.
4. Implémenter la recherche par similarité et les filtres par métadonnées CTI.
5. Ajouter la génération de réponses appuyées sur les extraits récupérés et leurs références.
6. Exposer le service avec FastAPI, documenter l’API et ajouter une authentification appropriée.
7. Évaluer la qualité de récupération, la pertinence des réponses, la latence et la fiabilité.

## Ce que le projet cherche à démontrer

Le projet ne consiste pas seulement à appeler un modèle de langage. Il vise à démontrer une chaîne d’ingénierie complète : préparation des données CTI, extraction adaptée à plusieurs structures, découpage contrôlé, embeddings, recherche avec métadonnées, génération appuyée sur des sources, API et évaluation.

La valeur du système devra être mesurée : une réponse est utile si les passages récupérés sont pertinents, si la réponse reste fidèle à ces passages et si l’analyste peut vérifier les références.

## Périmètre final visé

Le livrable visé est un prototype fonctionnel comprenant :

- un pipeline de préparation et d’indexation du corpus CTI ;
- un service de recherche et de génération RAG ;
- une API documentée et sécurisée ;
- des tests et un jeu de questions d’évaluation ;
- un rapport sur les performances et les limites ;
- une documentation d’architecture et de déploiement.

L’intégration MISP et un déploiement distribué sont des extensions possibles, à inclure seulement si elles servent les objectifs et restent réalisables dans le temps disponible.

## Proposition de présentation en 30 secondes

> Mon projet consiste à concevoir un assistant de Cyber Threat Intelligence fondé sur le RAG. Il prépare un corpus à partir de sources telles que MITRE ATT&CK, CISA KEV, le NVD, les avis CISA et OWASP. Pour répondre à une question, il recherche les passages pertinents, les fournit à un modèle de langage et retourne une réponse vérifiable avec ses sources. Le travail actuel porte sur la qualité des données, le découpage et l’indexation. Le périmètre final vise une API FastAPI sécurisée et une évaluation de la pertinence et des performances. La base vectorielle cible est encore à confirmer ; Qdrant est le candidat principal, et FAISS sert de première référence locale.
