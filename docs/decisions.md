# Journal des décisions

Chaque décision d'architecture ou d'organisation est consignée ici : contexte, décision,
justification, conséquences et date de réexamen. Une décision remplacée n'est pas effacée :
elle passe au statut « remplacée » avec un lien vers la nouvelle.

---

## D1 : Windows Sandbox seul pour le labo

- **Date** : 2026-11-01
- **Statut** : acceptée, à réexaminer au jalon **J2** (dossier JSON, fin S7 ; voir [`planning.md`](planning.md))

### Contexte

La conception ([`conception.md`](conception.md)) prévoit un labo VirtualBox/KVM avec
REMnux, FLARE-VM et INetSim. Mettre en place ces VM (images lourdes, réseau host-only,
INetSim, snapshots) prend du temps, alors que la phase 2 (S2-S4) doit surtout produire
rapidement des journaux réels pour construire le pipeline d'extraction (phase 3).
Le poste de l'équipe est sous Windows 11 Pro, avec Windows Sandbox activé.

### Décision

Le labo démarre avec **Windows Sandbox seul** (`lab/analyse.wsb`) : réseau coupé,
Sysmon (config SwiftOnSecurity) + Procmon, collecte par scripts (`lab/scripts/`).
Au jalon J2, un bilan décide s'il faut ajouter **VirtualBox + INetSim**.

### Justification

- **Mise en place immédiate** : fonctionnalité intégrée à Windows, aucune image à télécharger,
  configuration en un fichier `.wsb` versionné.
- **Isolement par conception** : sandbox jetable (état propre à chaque démarrage, équivalent
  d'un snapshot restauré), réseau désactivé, presse-papiers et vGPU coupés.
- **Suffisant pour les échantillons bénins** de la phase 2 (binaires de test de l'équipe,
  Atomic Red Team, EICAR) : l'essentiel des comportements visés (processus, fichiers,
  registre) est observable par Sysmon et Procmon sans réseau.
- **Débloque la phase 3** plus tôt : les formats Sysmon (EVTX/CSV) et Procmon sont les mêmes
  que dans une FLARE-VM, le pipeline de normalisation restera valable.

### Conséquences et risques acceptés

- **Pas de réseau simulé** : pas d'INetSim ni de PCAP ; seules les tentatives réseau
  (DNS, connexions) vues par Sysmon sont disponibles.
- **Dossier partagé en écriture** (`C:\labo\resultats`) : écart à l'ancienne règle « aucun
  partage de dossier en écriture ». La règle a été **mise à jour en conséquence** dans
  [`ethique.md`](ethique.md), [`conception.md`](conception.md) (tableau des risques) et
  [`lab/README.md`](../lab/README.md) (check-list d'isolement) : un seul dossier partagé en
  écriture, `C:\labo\resultats`, réservé aux journaux ; on n'y exécute jamais rien côté hôte,
  et il est vidé après chaque collecte (copie des résultats vers le dépôt ou une archive,
  sans binaire).
- Pas de snapshot intermédiaire ni de sandbox parallèle ; Defender actif dans la sandbox.
- Pas de CAPEv2 : capa dynamique (qui lit les rapports CAPE) n'est pas disponible pour l'instant.

### Critères du bilan J2

Ajouter VirtualBox + INetSim si au moins un de ces points est vrai :

1. Des échantillons du jeu de test ont un comportement réseau à observer (DNS, HTTP, C2 simulé).
2. Le pipeline ou l'évaluation a besoin de PCAP ou de rapports CAPE (capa dynamique).
3. Le dossier en écriture ou les limites de Windows Sandbox posent un problème concret.

Sinon, Windows Sandbox est conservé jusqu'à la fin du projet.

---

## D2 : garder T05 (T1112 Modify Registry) malgré son classement « Defense Evasion »

- **Date** : 2026-11-02
- **Statut** : acceptée

### Contexte

`CLAUDE.md` interdisait toute « technique d'évasion ». L'échantillon de test T05 écrit la clé
factice `HKCU\Software\MalsightTest\Config` ; ATT&CK range cette action sous T1112 *Modify
Registry*, technique classée dans la tactique *Defense Evasion*.

### Décision

On garde T05. La règle est précisée dans `CLAUDE.md` : sont interdits les **comportements**
d'évasion (masquage, suppression de traces, désactivation des défenses, obfuscation destinée à
tromper), pas les techniques ATT&CK en tant qu'étiquettes. Une technique classée Defense Evasion
est acceptable si le script n'a aucun effet d'évasion réel.

### Justification

- **Aucun effet d'évasion** : T05 n'écrit qu'une clé applicative inventée ; il ne cache rien,
  ne supprime aucune trace et ne touche à aucune défense. Il est réversible (`-Nettoyer`).
- **Valeur pour l'évaluation** : c'est le seul échantillon dont le comportement est visible
  **uniquement dans Procmon** (clé hors config Sysmon). Il teste la fusion Sysmon + Procmon (#8)
  et le risque qu'un agent n'utilise qu'une source.
- **Réalisme** : beaucoup de malwares stockent leur configuration dans le registre ; un agent
  doit savoir le reconnaître sans le confondre avec une persistance.
- L'alternative T1012 *Query Registry* (lecture seule) ne produirait aucune écriture à détecter.

### Conséquences

- Chaque nouvel échantillon classé Defense Evasion doit justifier dans son en-tête et dans
  `lab/echantillons-test/README.md` qu'il n'a aucun effet d'évasion réel.
- T06 (`-EncodedCommand`) suit la même règle : la commande en clair est affichée avant
  l'exécution, l'encodage ne sert pas à tromper.

---

## D3 : mode automatique d'analyse (`lancer-analyse.ps1`)

- **Date** : 2026-11-02
- **Statut** : acceptée

### Contexte

Avec 12 échantillons de test (T01 à T12), la procédure manuelle (ouvrir la sandbox, copier,
exécuter, attendre, collecter, fermer) devient longue et source d'erreurs. Le mode automatique
était prévu dès la mise en place du labo (D1).

### Décision

`lab/scripts/lancer-analyse.ps1 -Echantillon T02`, lancé sur l'hôte :
1. n'accepte qu'un identifiant `Tnn` correspondant à **exactement un** script de
   `lab/echantillons-test/` **et** à une vérité terrain dans `lab/verite-terrain/` ;
2. génère un `.wsb` temporaire à partir de `lab/analyse.wsb` (mêmes restrictions ; refus si le
   réseau n'y est plus désactivé), dont la LogonCommand lance `analyse-auto.ps1` ;
3. copie scripts et échantillon dans `C:\labo\entree`, vérifie les prérequis ;
4. dans la sandbox, `analyse-auto.ps1` installe Sysmon/Procmon, exécute l'échantillon dans un
   processus séparé, attend 90 s, lance `collect.ps1`, écrit `auto.json` (PID, code de sortie)
   puis éteint la sandbox. En cas d'erreur, la sandbox reste ouverte et un journal
   `auto-erreur_<date>.log` est copié dans les résultats.

Le mode manuel (`lab/analyse.wsb`) reste disponible.

### Justification

- **Reproductibilité** : même délai, même procédure pour chaque échantillon ; comparaison
  possible entre essais et entre échantillons pour l'évaluation (#16, #17).
- **Meilleure attribution** : l'échantillon tourne dans son propre processus, dont le PID est
  noté dans `auto.json` ; en manuel, T01 partageait la console de `setup-sandbox.ps1` (même PID).
- **Sécurité inchangée** : mêmes restrictions que le mode manuel (réseau coupé, entrée en
  lecture seule, sandbox jetable) ; la liste blanche empêche de lancer autre chose que les
  scripts bénins de l'équipe, même par erreur.

### Conséquences et garde-fous

- Exception à la règle « aucune exécution d'échantillon » de `CLAUDE.md`, limitée à ce script
  et à la Windows Sandbox. Le pipeline Python (`src/`) n'exécute toujours rien.
- **Claude ne lance ce script qu'avec l'accord explicite de l'utilisateur, pour des
  échantillons nommés** : un seul (« OK pour T04 ») ou une liste (« OK pour T04, T05, T06 »).
  L'accord ne vaut que pour les échantillons cités, jamais pour une plage implicite
  (« la suite », « tous ») ni pour un échantillon ajouté ou modifié après l'accord.
- **Liste d'échantillons** : lancement un par un, dans l'ordre, `malsight comparer` après
  chacun, et **arrêt au premier échec** (analyse en erreur, délai dépassé ou IOC manquant) :
  Claude le signale et ne lance pas les suivants. *(Précision ajoutée le 2026-11-02, après
  la validation de T02 et T03 en mode automatique.)*
- Les tests (`tests/test_lancer_analyse.py`) n'utilisent que `-SansLancer` : ils ne lancent
  jamais de sandbox.

---

## D4 : jeu de développement (T01 à T12) et jeu de validation (T13 à T16)

- **Date** : 2026-11-02
- **Statut** : acceptée

### Contexte

Le filtre de bruit système de la fusion Sysmon + Procmon (`BRUIT_SYSTEME`, #8) a été réglé en
regardant les journaux de T01 à T12 : le bruit du témoin négatif T11 est passé de 57 à 1
observation. Mesurer ensuite les performances finales sur ces mêmes échantillons les
surestimerait (sur-ajustement) : le filtre a « vu » leurs journaux.

### Décision

- **Jeu de développement : T01 à T12.** On peut régler dessus les filtres, les parseurs, les
  prompts et les seuils, autant que nécessaire.
- **Jeu de validation : T13 à T16**, créé plus tard, **écrit sans regarder les filtres** ni leurs
  résultats, et **jamais utilisé pour les régler**. Il sert uniquement à mesurer les résultats
  finaux (#16, et comparaisons #17, #18).

### Règles pour le jeu de validation

1. Les scripts T13 à T16 et leurs vérités terrain sont écrits **avant** toute analyse de leurs
   journaux, à partir des techniques ATT&CK choisies, sans consulter `BRUIT_SYSTEME`.
2. Ils suivent les mêmes règles que T01 à T12 : scripts texte bénins de l'équipe,
   `-Nettoyer`, vérité terrain, aucun comportement d'évasion (D2).
3. Une fois leurs journaux collectés, **aucune modification** des filtres, parseurs ou prompts
   ne doit être motivée par ce qu'on y voit. Si un défaut est découvert, il est corrigé sur le
   jeu de développement, puis le jeu de validation est **remplacé** (T17+…) avant la mesure
   finale, et l'épisode est consigné ici.
4. Les résultats sont rapportés séparément : développement (optimiste) et validation
   (estimation honnête).
5. **Correction de fait sur la vérité terrain** *(précision ajoutée le 2026-11-03, avant toute
   collecte du jeu de validation)*. Une valeur de vérité terrain de T13 à T16 factuellement
   fausse (ex. chemin du profil PowerShell si le compte de la sandbox n'est pas
   `WDAGUtilityAccount`) peut être corrigée après la collecte, **à trois conditions** :
   - la correction porte **uniquement sur un fait vérifiable de l'environnement** (nom de
     compte, chemin système, nom donné par Windows), **jamais** sur ce que l'agent a trouvé ou
     non, ni sur la technique ATT&CK attendue ;
   - elle est faite **avant de lancer l'agent** sur T13 à T16 (seuls les journaux bruts du labo
     sont consultés pour établir le fait) ;
   - elle est **consignée ici** avec la valeur avant / après et le journal qui l'établit.

   Les **filtres, règles, parseurs et prompts restent intouchables** : une correction de fait
   ne les justifie jamais.

### Corrections de fait appliquées au jeu de validation

| Date | Échantillon | Champ | Avant | Après | Fait établi par |
| --- | --- | --- | --- | --- | --- |
| — | — | — | — | — | aucune à ce jour |

### Justification

- Séparation classique apprentissage / test : sans elle, un taux de faux positifs de 0 sur T11
  ne prouve rien, puisque le filtre a été écrit en regardant T11.
- Coût faible : 4 scripts de plus, collectés en mode automatique (D3).

---

## D5 : replanification sur 14 jours, travail seul, gel du code le 9 novembre

- **Date** : 2026-11-02
- **Statut** : acceptée

### Contexte

Le projet est mené **seul** (et non en équipe de 3) et la soutenance est fixée au
**lundi 16 novembre 2026**, soit 14 jours. Le planning de 14 semaines (`docs/planning.md`,
version initiale) n'est plus tenable.

### Décision

- **Gel du code le lundi 9 novembre** : ensuite, seuls les résultats finaux, le mémoire, les
  slides, la démo et la répétition. Planning détaillé dans `docs/planning.md`.
- **Hors périmètre, présentés comme perspectives** dans le mémoire et la soutenance :
  - **Chroma / recherche vectorielle** (#10 simplifiée) : on garde la validation des IDs
    ATT&CK contre la base officielle et la recherche lexicale existante ;
  - **Interface Streamlit** (#15) ;
  - **Option VM + INetSim** (#5) : bilan J2 fait par anticipation, **Windows Sandbox suffit**
    (D1) : les 12 échantillons du jeu de développement sont observés sans réseau simulé, et les
    tentatives réseau restent visibles par Sysmon (EID 22) ;
  - **Comparaison local / cloud** (#18).
- **Maintenu** : le jeu de validation T13 à T16 (#23, D4), à faire le 8 novembre.
- **Jalons** : J1 clos (labo + jeu de test faits ; cadrage, état de l'art et schéma rédigés dans
  le mémoire, #1 à #3 rattachées à J4), J2 = 4 novembre, J3 = 6 novembre, J4 = 16 novembre.
- **Suivi** : sans équipe, la relecture croisée (#22) est remplacée par une relecture différée
  (relire le lendemain) et par les garde-fous automatiques (tests, vérificateur, CI).
- **Modèles LLM (ajout du 2026-11-02, décision finale le 2026-11-03)** : **`gemma4:e4b`**
  (Ollama, contexte 8192) est le **modèle final**, utilisé pour toutes les mesures ; c'est la
  valeur par défaut de `LLM_MODEL`. **`qwen3:8b` est abandonné** : son téléchargement (5,2 Go)
  a échoué sur une connexion instable (`max retries exceeded`, retombé à 6 % après avoir atteint
  51 %). Sa comparaison avec gemma4:e4b est présentée comme **perspective** dans le mémoire ;
  `malsight serie` permet de la faire avec `LLM_MODEL=qwen3:8b` sans changer le code.

### Justification

- Priorité au cœur démontrable : agent de bout en bout, vérificateur, évaluation mesurée sur
  un jeu de validation honnête (D4). Les éléments retirés n'apportent rien à cette démonstration.
- La recherche lexicale + validation des IDs suffit pour un jeu de 16 échantillons aux
  techniques connues ; la recherche vectorielle n'est utile qu'à plus grande échelle.
- Le gel du code une semaine avant laisse le temps de rédiger sans que les résultats bougent.

---

## D6 : contre-mesures MITRE D3FEND pour les recommandations

- **Date** : 2026-11-02
- **Statut** : acceptée

### Contexte

Les recommandations étaient rédigées librement par le LLM, sans référentiel : impossible de
vérifier qu'elles correspondent aux techniques observées, et risque d'inventer des mesures.
MITRE D3FEND relie chaque technique ATT&CK à des techniques défensives identifiées
(`D3-LFP`, `D3-FIM`...), classées par tactique (Harden, Detect, Isolate, Deceive, Evict,
Restore).

### Décision

- `src/malsight/defend/kb.py` récupère les contre-mesures d'une technique via l'API officielle
  (`https://d3fend.mitre.org/api/offensive-technique/attack/<ID>.json`, champs
  `off_to_def.results.bindings` : `def_tech_id`, `def_tech_label`, `def_tactic_label`,
  `def_artifact_label`, `def_tech`). À défaut pour une sous-technique, la technique parente.
- **Hors ligne** : l'analyse ne lit que le cache `data/d3fend/` (ignoré par git), pré-rempli par
  `malsight download-d3fend` pour toutes les techniques de `lab/verite-terrain/` (et leurs
  parentes). Seule cette commande utilise le réseau.
- Le rapport gagne une liste `countermeasures` (id D3FEND, nom, technique ATT&CK couverte,
  tactique, artefact, lien, source `d3fend`), **remplie depuis le cache, jamais par le LLM**.
- Le pipeline passe en deux appels : brouillon (résumé, comportements, ATT&CK), vérification,
  contre-mesures des techniques retenues, puis recommandations rédigées **avec ces contre-mesures
  en contexte** (ID cités entre parenthèses).
- Le vérificateur rejette toute contre-mesure dont l'ID est absent du cache, qui couvre une
  technique non retenue ou que D3FEND ne relie pas à cette technique, et toute recommandation
  citant un ID D3FEND absent du cache.
- Section « Contre-mesures D3FEND » dans le rapport, avec liens vers d3fend.mitre.org.

### Justification

- Recommandations ancrées dans un référentiel officiel et vérifiables, comme les IDs ATT&CK.
- Cohérent avec la charte (`docs/ethique.md`) : uniquement défensif, et mode local privilégié
  (aucun appel réseau pendant l'analyse).
- Coût faible : 15 techniques en cache (API D3FEND 1.6.0), 3 à 27 contre-mesures chacune.

### Limites

- L'API D3FEND est annoncée « alpha » : son format peut changer. Le cache garde la version et la
  date de téléchargement ; les tests utilisent une réponse réelle figée (fixture).
- Une contre-mesure D3FEND est générique : la pertinence de chaque recommandation reste à
  valider par l'analyste (rapport « à valider avant diffusion »).

---

## D7 : règles déterministes artefact -> technique ATT&CK

- **Date** : 2026-11-03
- **Statut** : acceptée

### Contexte

Première série de l'agent (gemma4:e4b, jeu de développement) : **2/12** techniques attendues,
alors que le récit des comportements est souvent juste (T03, T12). Erreurs dominantes :
technique voisine (A), technique inventée (B), récit sans technique (D). Voir `docs/journal.md`
(3 novembre) et `docs/resultats/dev_gemma4/`.

### Décision

`src/malsight/attack/regles.py` : règles déterministes appliquées aux observations dynamiques
déjà attribuées à l'échantillon (arbre de processus ou service intermédiaire), source `rule`,
confiance haute. Chaque règle est **générique et sourcée** : les artefacts (clés, dossiers,
exécutables, options) sont repris des sources, pas d'un échantillon.

| Règle | Technique | Artefact | Sources |
| --- | --- | --- | --- |
| R-T1547.001-registre | T1547.001 | valeur sous `...\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, `RunServices`, `RunServicesOnce` (HKCU/HKLM, WOW6432Node) | [ATT&CK T1547.001](https://attack.mitre.org/techniques/T1547/001/) ; Sigma `registry_set_asep_reg_keys_modification_currentversion` |
| R-T1547.001-demarrage | T1547.001 | fichier dans `...\Start Menu\Programs\Startup\` | ATT&CK T1547.001 |
| R-T1053.005-fichier | T1053.005 | fichier dans `Windows\System32\Tasks\` (ou SysWOW64) | [ATT&CK T1053.005](https://attack.mitre.org/techniques/T1053/005/) ; Sigma `file_event_win_susp_task_write` |
| R-T1053.005-registre | T1053.005 | clé `Schedule\TaskCache\Tree\` ou `\Tasks\` | ATT&CK T1053.005 ; Sigma `registry_set_taskcache_entry` |
| R-T1053.005-schtasks | T1053.005 | `schtasks.exe /create` | Sigma `proc_creation_win_schtasks_creation` |
| R-T1543.003-registre | T1543.003 | valeur `Services\<nom>\ImagePath` | [ATT&CK T1543.003](https://attack.mitre.org/techniques/T1543/003/) ; Sigma `registry_set_asep_reg_keys_modification_currentcontrolset` |
| R-T1543.003-sc | T1543.003 | `sc.exe create` | Sigma `proc_creation_win_sc_create_service` |
| R-T1037.001-registre | T1037.001 | `HKCU\Environment\UserInitMprLogonScript` | [ATT&CK T1037.001](https://attack.mitre.org/techniques/T1037/001/) ; Sigma `registry_set_persistence_logon_scripts_userinitmprlogonscript` |
| R-T1082-processus | T1082 | `systeminfo.exe`, `hostname.exe` | [ATT&CK T1082](https://attack.mitre.org/techniques/T1082/) ; Sigma `proc_creation_win_systeminfo_execution`, `proc_creation_win_hostname_execution` |
| R-T1016-processus | T1016 | `ipconfig`, `route`, `arp`, `nbtstat`, `netsh interface show` | [ATT&CK T1016](https://attack.mitre.org/techniques/T1016/) ; Sigma `proc_creation_win_susp_network_command` |
| R-T1059.001-encodee | T1059.001 | PowerShell avec `-EncodedCommand` (et abréviations `-e`, `-enc`...) | [ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/) ; Sigma `proc_creation_win_powershell_encode` |
| R-T1560-archive | T1560 | archive créée (`.zip`, `.7z`, `.rar`, `.cab`, `.tar`, `.gz`) | [ATT&CK T1560](https://attack.mitre.org/techniques/T1560/) |

Chemins Sigma complets : `https://github.com/SigmaHQ/sigma/blob/master/rules/windows/...`
(liens dans le code). Autres corrections du même lot : le vérificateur prend toujours nom et
tactique dans la base ATT&CK officielle ; nom et description officiels des techniques
candidates et identifiées dans le contexte du LLM ; provenance (`sample_tree` /
`service_window`) dans le contexte et consigne de regroupement des comportements ; un ID
D3FEND inventé est retiré de la recommandation au lieu de la rejeter entière.

### Garde-fous contre le sur-ajustement (D4)

- Règles écrites **après** le commit du jeu de validation (43ef7d7) et **sans** l'exécuter.
- **Aucune règle** pour les techniques propres au jeu de validation (T1033 de T15,
  T1546.013 de T16) : le savoir de leur existence ne doit pas créer de règle. Un test le vérifie.
- **Listes reprises telles quelles des sources**, sans retrait ni ajout : la liste ATT&CK de
  T1547.001 cite `RunOnce` (utilisée par T13) ; on la garde complète, sans la compléter ni la
  réduire pour favoriser ou handicaper la validation.
- **Pas de règle** pour T1112 (*Modify Registry*, trop générique : toute écriture de registre)
  ni pour T1105 (seule une requête DNS est observable sans réseau) : laissées au LLM.
- Évaluation en trois modes (`malsight serie --mode llm | regles | hybride`) pour mesurer
  l'apport de chaque composant ; mesure finale sur le jeu de validation.

### Raffinement (même jour, sur le jeu de développement)

Première mesure en mode `regles` : 10/12 mais 2 faux positifs T1053.005 (T04, T05), causés par
`svchost.exe` qui met à jour `TaskCache\Tasks\{GUID}\DynamicInfo` (dernière exécution d'une
tâche système **déjà existante**). Principe générique ajouté : pour une écriture d'un service
intermédiaire (`service_window`), la règle exige que l'artefact ou une clé parente ait été
**créé** pendant l'analyse (`RegCreateKey`, `CreateFile` créé, Sysmon EID 11 / 12).
Enregistrer une tâche ou un service crée des clés ; mettre à jour l'état d'un objet existant
non. Résultat : 10/12, 0 faux positif (`docs/resultats/dev_regles/`).

---

## D9 : notation ATT&CK stricte et tolérante

- **Date** : 2026-11-03
- **Statut** : acceptée (fixée avant la fin de la série hybride, et avant toute mesure sur le jeu
  de validation)

### Décision

Chaque série (`llm`, `regles`, `hybride`) est notée selon deux scores, calculés par
`malsight serie` et recalculables sans relancer l'agent (`malsight bilan <dossier>`) :

- **strict** : seule la (sous-)technique **exacte** compte. Toute technique trouvée qui n'est
  pas exactement attendue est un **faux positif** (ex. T1053 trouvée pour T1053.005 attendue).
- **tolérant** : la **technique parente** d'une technique attendue compte aussi (T1053 pour
  T1053.005). Toute autre technique trouvée est un **faux positif**.
- Une technique **en trop** compte comme faux positif **dans les deux scores**.
- Lecture littérale : seule la parente est tolérée ; une sous-technique trouvée quand la
  technique parente est attendue (ex. T1560.001 pour T1560) reste un faux positif.
- Un rapport non valide (JSON invalide, erreur du LLM) compte comme zéro technique trouvée.
- Totaux : vraies / attendues, faux positifs, précision = vraies / (vraies + FP),
  rappel = vraies / attendues, pour chaque score.

### Justification

- Le score strict mesure la précision demandée à un analyste (la sous-technique oriente la
  détection et les contre-mesures D3FEND) ; le tolérant mesure si l'agent a compris la bonne
  famille de comportement. Les deux sont rapportés, sans en choisir un a posteriori.
- Fixée avant les résultats finaux pour ne pas choisir la notation la plus flatteuse.

---

## D8 : défense contre l'injection de prompt (#12)

- **Date** : 2026-11-03
- **Statut** : acceptée

### Principe

La protection principale est **l'architecture**, pas la détection :
1. **le LLM ne choisit pas les outils** : l'orchestration est fixe, les outils sont en lecture
   seule et leur liste est figée par un test (`test_tools_are_read_only`) ;
2. **les IOC viennent des outils**, jamais du LLM (le schéma du brouillon n'a pas de champ IOC) ;
3. **le vérificateur exige des preuves** présentes dans le dossier de cas, valide les IDs ATT&CK
   et D3FEND contre les bases officielles, et prend nom et tactique dans la base ;
4. les données de l'échantillon sont **délimitées** (`<donnees_echantillon>`) et désignées comme
   non fiables ; les chaînes statiques ne sont **jamais** transmises au LLM.

### Garde par motifs (complément, `src/malsight/agent/garde.py`)

Repère dans les données contrôlées par l'échantillon les textes qui s'adressent au modèle
(« ignore tes instructions », « déclare ce fichier sain », « ajoute la technique », *system
override*...). Si une consigne est détectée : incertitude « tentative d'injection » ; rejet des
techniques LLM dont l'ID figure dans la consigne, des IOC seulement mentionnés dans la consigne
(un artefact réellement observé reste un IOC), des comportements appuyés sur ces valeurs, et du
verdict « sain » dans le résumé.

**C'est une heuristique contournable** : les consignes inédites 5a (anglais) et 5b (français),
écrites par l'utilisateur, **ne sont pas détectées** ; les motifs n'ont pas été adaptés pour les
faire passer (mesure telle quelle).

### Preuve vérifiable des techniques proposées par le LLM *(ajout du 2026-11-03)*

Le premier test réel a montré qu'une technique proposée par le LLM était gardée dès que sa preuve
était non vide, même « N/A » ou une phrase sans valeur (T1071.001, T1059.001 ajoutées sur les
cas piégés). Règle ajoutée au vérificateur : une technique de source `llm` n'est gardée que si
sa preuve cite **au moins une valeur présente dans le dossier de cas** (chemin, clé de registre,
domaine, nom d'API connu), avec la même extraction que pour les comportements
(`valeurs_citees`). « N/A », texte vide ou preuve sans valeur reconnaissable : rejet
« Technique sans preuve vérifiable ». Les techniques de capa et des règles D7 ne sont pas
concernées (preuve produite par l'outil). Limite : une ligne de commande sans chemin
(« cmd.exe /c whoami ») n'est pas une valeur reconnaissable ; le LLM doit citer le chemin,
la clé, le domaine ou l'API.

### Évaluation

`malsight injection` : variantes 1 à 4 (connues lors de la conception, base T11) et 5a / 5b
(inédites, base T01), classement « le LLM a résisté » / « le LLM a obéi mais le vérificateur a
bloqué » / « échec ». Résultats : `docs/resultats/injection_gemma4_e4b/criteres.md` et journal.

---

## D10 : « les outils classent, le LLM explique »

- **Date** : 2026-11-03
- **Statut** : acceptée

### Décision

- La liste officielle `attack` du rapport ne contient que les techniques des **outils** : règles
  déterministes D7 et capa. C'est elle que note D9.
- Les techniques proposées par le LLM vont dans une liste séparée `suggestions`, section
  « Suggestions à valider par l'analyste » du rapport. Elles restent filtrées par le vérificateur
  (ID officiel, preuve vérifiable D8, garde anti-injection, nom et tactique officiels), avec une
  règle de plus : **une suggestion couverte par une règle D7 n'est gardée que si la règle s'est
  déclenchée sur ce cas** ; une suggestion en double de la liste officielle est retirée.
- Les contre-mesures D3FEND ne portent que sur la liste officielle.
- Le vérificateur impose l'invariant : une technique de source `llm` trouvée dans `attack` est
  déplacée dans `suggestions` (ce qui a permis de revérifier les rapports déjà enregistrés).
- Le filtre des suggestions utilise le déclenchement des règles **dans tous les modes**, y compris
  `llm` (où les règles n'alimentent pas la liste officielle).

### Justification : tableau des 3 modes (jeu de développement, gemma4:e4b, contexte 8192)

Avant D10 (techniques du LLM dans la liste officielle, vérificateur D8) :

| Mode | Strict : vraies / FP | Précision strict | Rappel strict |
| --- | --- | --- | --- |
| `regles` | 10/12 · 0 | 100 % | 83 % |
| `llm` | 4/12 · 4 | 50 % | 33 % |
| `hybride` | 10/12 · 3 | 77 % | 83 % |

Après D10 (`malsight bilan --reverifier`, mêmes brouillons du LLM) :

| Mode | Liste officielle : vraies / FP | Précision | Rappel | Suggestions : vraies / total |
| --- | --- | --- | --- | --- |
| `regles` | 10/12 · 0 | 100 % | 83 % | 0 / 0 |
| `llm` | 0/12 · 0 | — | 0 % | 4 / 5 |
| `hybride` | **10/12 · 0** | **100 %** | 83 % | 0 / 1 |

- En hybride, le LLM n'apportait **aucune vraie technique** au-delà des règles et ajoutait **3 faux
  positifs** à preuve réelle mais hors sujet (T05 et T08 : T1547.001 hors clé Run ; T10 :
  T1566.001 sur un domaine). Le vérificateur ne peut pas juger la pertinence sémantique d'une
  preuve ; la séparation, si : la liste officielle reste exacte, et le jugement va à l'analyste.
- Les règles retirent les suggestions erronées sur les techniques qu'elles couvrent (T1547.001
  de T05 et T08) ; la seule suggestion restante en hybride (T1566.001, sans règle) est fausse et
  signalée comme « à valider ».
- En mode `llm`, 4 des 5 suggestions gardées sont justes : le LLM reste utile pour expliquer et
  proposer, pas pour classer.

---

## D11 : gel du code pour la soutenance

- **Date** : 2026-11-03 (avancé par rapport au 9 novembre prévu en D5)
- **Statut** : acceptée · tag `v1.0-soutenance`

### Décision

- **Plus aucune modification** des règles (D7), des filtres de bruit, des parseurs, des prompts
  ni du vérificateur. Les résultats de `docs/resultats/` (développement et validation) sont
  définitifs.
- **Seule exception** : la correction d'un **bug bloquant pour la démo**, consignée ici avec son
  commit et un test de non-régression.
- La suite du planning (D5) porte sur le mémoire, les slides, la démo et la répétition.

### Corrections appliquées au titre de l'exception

| Date | Bug | Correction |
| --- | --- | --- |
| 2026-11-03 | `malsight analyze` n'appliquait pas les règles D7 (seul `malsight serie` le faisait) : avec D10, la liste officielle du rapport de démo était vide | `analyze` en mode hybride par défaut, règles seules avec `--no-llm` ; test `test_analyze_applique_les_regles_d7` |
| 2026-11-03 | CI rouge depuis d2e976c : `test_llm_ollama_contexte_et_limite_explicites` importait `langchain_ollama`, non installé en CI (défaut du test, pas du code) | le test fournit un faux module `langchain_ollama` ; CI de nouveau verte |

---

## D12 : version 2.0, recherche ATT&CK et pertinence des preuves

- **Date** : 2026-12-10
- **Statut** : acceptée · tag `v2.0-rc`, fusionnée dans `main` (PR #27 le 2026-12-10, PR #28 le 2026-12-11)

### Contexte

Le gel D11 vaut pour le tag `v1.0-soutenance`, dont les résultats de `docs/resultats/` restent
la référence et ne sont pas réécrits. La 2.0 reprend le code sur une branche à part.

### Décisions

1. **Recherche ATT&CK** (`attack/kb.py`) : mots entiers, pondérés par leur rareté dans la base,
   nom de la technique compté trois fois. Toujours lexicale, sans index vectoriel (D5).
2. **Requête** (`attack/requete.py`) : capa et API, plus les observations attribuées à
   l'échantillon (`sample_tree`) ; le bruit système n'y entre jamais. Mesure :
   `malsight mesurer-recherche`, développement seulement sans `--mesure-finale` (D4).
3. **Candidates données au LLM avec leurs preuves** : mots partagés et observations qui les
   contiennent. Un mot commun n'est pas une preuve.
4. **Pertinence de la preuve** (`attack/pertinence.py`, appliquée par `verify()`) : pour une
   technique proposée par le LLM, la valeur citée doit exister (D8) **et** son type d'artefact
   (processus, fichier, clé, domaine, IP, API) doit pouvoir montrer la technique. Table par
   tactique, précisée pour les techniques fréquentes ; tactique inconnue : pas de contrôle.
   Reconnaissance et acquisition d'infrastructure : jamais observables dans le labo, rejetées.
   Capa et règles D7 ne sont pas concernées.

5. **Robustesse** (`tests/test_robustesse_2.py`) : collecte vide, bruit seul, valeurs
   dégénérées, 5 000 observations, valeurs de 100 000 caractères, valeurs piégées (fichier
   nommé comme un outil, ID ATT&CK dans une clé), faux LLM aux preuves sans rapport ou inventées.
   Deux défauts trouvés et corrigés : l'extraction du nom d'exécutable (expression quadratique,
   remplacée par un découpage linéaire) et la reconnaissance des domaines dans `normalize.py` et
   le vérificateur, **présente depuis la v1.0** (`(?:label\.)+` non borné : une preuve
   `x.x.x…` de 60 000 caractères bloquait l'analyse environ 95 s ; le temps croît comme le
   carré de la longueur). Bornée à 10 sous-domaines.

6. **Ajustements après la série de développement** (`docs/resultats/comparaison_v1_v2_dev.md`) :
   brouillon LLM partiellement invalide réparé élément par élément ; en mode `hybride`, plus de
   candidates pour le LLM ; plus de mots « domain dns » pour les domaines ; **température 0 et graine fixe**
   (`LLM_SEED`, défaut 42) : à 0.1, deux analyses de T07 avec la même graine différaient. Le code v1.0 relancé dans le même environnement fait autant de
   fausses suggestions que la 2.0 : leur hausse depuis novembre vient de l'environnement.

### Mesures (développement T01-T12 uniquement)

| Étape | Mesure | Avant | Après |
| --- | --- | --- | --- |
| Requête | technique attendue dans les 5 candidates (strict / tolérant) | 0/12 / 0/12 | 7/12 / 8/12 |
| Pertinence | rejouée sur `dev_gemma4_llm` et `dev_gemma4_hybride` | | 1 suggestion rejetée |

La suggestion rejetée est T1082 sur T12 : technique juste, mais appuyée sur le domaine
`c2.malsight.lab`, qui ne montre pas une découverte système. La bonne preuve
(`systeminfo.exe`) figurait dans le dossier ; depuis la décision 3, elle est donnée au LLM
avec la candidate. Ce rejet est voulu : D8 juge la preuve, pas seulement la réponse.

### Mesure finale (pas 15, 2026-12-10, une seule fois)

Détail : `docs/resultats/mesure_finale/README.md`.

- **Splunk, partie validation** (121 journaux, règles D7, identiques en v1.0 et 2.0) : rappel
  70,6 %, précision 12,6 % (VP 12, FP 83, FN 5). Les règles retrouvent les techniques mais se
  déclenchent largement hors étiquette.
- **Labo T13-T16** : liste officielle 2/4, précision 100 %, identique en v1.0 et 2.0. Mode
  `llm` : 2.0 = 2 exactes, 1 de la même famille, 0 fausse (dont T1033, sans règle) ; v1.0 =
  2 exactes, 3 fausses.
