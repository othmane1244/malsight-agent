# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

HTML statique généré par la commande `malsight tableau` (Jinja2, déjà utilisé pour les rapports, échappement automatique activé). Aucun serveur, aucune nouvelle dépendance : les pages s'ouvrent par double-clic, hors ligne. Choix confirmé par l'utilisateur le 10 décembre 2026.

## Users

- **Le jury de soutenance** (projet académique, cours « IA avancée en cybersécurité ») : doit comprendre en quelques minutes ce que fait MalSight, comment il est évalué et où sont ses limites.
- **L'analyste** (l'équipe projet, puis tout analyste SOC débutant) : parcourt les cas analysés, vérifie les preuves, revoit les faux positifs du dataset et exporte ses verdicts.

Les deux publics sont prioritaires à égalité (confirmé).

## Product Purpose

MalSight est un pipeline défensif et pédagogique d'analyse comportementale de malwares : il lit des journaux déjà collectés (Sysmon, Procmon, CAPE), classe les comportements en techniques MITRE ATT&CK par règles déterministes sourcées, fait expliquer le cas par un LLM local, puis vérifie chaque affirmation contre les preuves. Le tableau de bord rend ces résultats consultables et vérifiables : réussir, c'est qu'un lecteur puisse remonter de n'importe quel chiffre ou technique jusqu'à sa preuve.

## Positioning

« Les outils classent, le LLM explique, l'humain valide » (décision D10). La liste officielle des techniques vient des règles ; les propositions du LLM restent des suggestions séparées ; le vérificateur rejette ce qui n'a pas de preuve. Un tableau de bord qui mélangerait ces trois niveaux trahirait le produit.

## Operating Context

- Démonstration le jour de la soutenance, sur un ordinateur portable, souvent projeté.
- Travail d'analyse sur Windows 11, dans un navigateur, sans réseau nécessaire.
- Données lues : `docs/resultats/*/bilan.json` et `report.json` (jeu local T01–T16, modes règles / LLM / hybride), `docs/resultats/injection_gemma4_e4b/`, `data/datasets/splunk_manifeste.json` et l'évaluation de la partie développement du dataset Splunk Attack Data.

## Capabilities and Constraints

- Lecture seule : le tableau de bord n'exécute rien, ne contacte aucun réseau, ne modifie aucun résultat.
- La partie validation du dataset est figée : le tableau de bord ne la mesure jamais ; il l'affiche comme « non mesurée » tant que la mesure finale n'a pas été lancée volontairement.
- Développement et validation ne sont jamais additionnés.
- Indicateurs dangereux (URL, domaines, IP) affichés **neutralisés** (`hxxp://`, `exemple[.]com`, `10[.]0[.]0[.]1`), jamais cliquables ; lignes de commande lisibles mais jamais cliquables (confirmé).
- Tout texte issu des journaux est échappé : il peut contenir du HTML ou du JavaScript écrit par un échantillon.
- L'antivirus du poste peut bloquer des fichiers contenant des lignes de commande malveillantes : le tableau de bord doit rester utilisable si une page est bloquée.
- Langue : français.

## Evidence on Hand

- Jeu local T01–T16 : bilans réels des modes `regles`, `llm`, `hybride` (dev T01–T12, validation T13–T16) et rapports par échantillon.
- Test anti-injection : 6 variantes, rapports et critères (`docs/resultats/injection_gemma4_e4b/`).
- Dataset Splunk Attack Data : 306 journaux, manifeste et découpage figé ; évaluation des règles sur la partie développement.
- Absences à ne pas inventer : aucune mesure sur la validation Splunk, aucune revue humaine des faux positifs encore faite, aucun résultat du mode hybride sur Splunk.

## Product Principles

1. Chaque chiffre mène à sa preuve.
2. Ce que les outils établissent, ce que le LLM propose et ce que le vérificateur rejette restent visuellement distincts.
3. Montrer les limites aussi clairement que les réussites.
4. Ne jamais rendre un indicateur dangereux actionnable.
5. Rien d'inventé : une valeur absente s'affiche comme absente.

## Accessibility & Inclusion

Projection en salle (contraste élevé, texte lisible de loin) ; navigation au clavier ; aucune information portée par la couleur seule.
