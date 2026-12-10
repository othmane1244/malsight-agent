# Rapport d'analyse : T14_tache_com.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `e6da01058c5ac5a5fcbdb6a33ef6c4ba04aa2f95654ff16b591d4bb7f31ca044` |
| MD5 | `350ff8888502b035739809902f90610b` |
| Type | unknown |
| Taille | 1721 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T14_tache_com.ps1`) qui exécute plusieurs modifications de registre et de fichiers système. L'activité observée est principalement axée sur la création et la modification d'entrées de la planification des tâches Windows (Task Scheduler) et sur l'écriture de données dans des clés de registre de télémétrie système (SRUM). Toutes les modifications de registre et la création de fichiers sont attribuées à des processus système (`svchost.exe`), ce qui rend l'attribution directe de l'action à l'échantillon incertaine.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et modification d'une tâche planifiée Windows | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14` | observé |
| Écriture d'un fichier de tâche planifiée dans le système | `C:\Windows\System32\Tasks\MalsightTest14` | observé |
| Modification de clés de registre de télémétrie système (SRUM) | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable` | observé |
| Modification de clés de registre système générales | `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `e6da01058c5ac5a5fcbdb6a33ef6c4ba04aa2f95654ff16b591d4bb7f31ca044` | fichier |
| md5 | `350ff8888502b035739809902f90610b` | fichier |
| file_path | `C:\Windows\System32\Tasks\MalsightTest14` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Plain\{B2F663AA-D5A2-4529-B716-3585F6D73624}` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Actions` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Description` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\DynamicInfo` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Hash` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Path` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Schema` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\Triggers` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{B2F663AA-D5A2-4529-B716-3585F6D73624}\URI` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14\Id` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14\Index` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14\SD` | extraction |
| registry_key | `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1053](https://attack.mitre.org/techniques/T1053/) | Scheduled Task/Job | execution, persistence, privilege-escalation | medium | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest14 |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des tâches planifiées (Task Scheduler) en surveillant les événements de création ou de modification de clés de registre critiques.
- Mettre en place des règles de détection (Sysmon/Sigma) pour alerter sur toute écriture dans les chemins de registre liés au planificateur de tâches, en particulier les clés de type 'TaskCache'.
- Durcir les permissions de registre pour les chemins de télémétrie système (SRUM) afin de limiter l'écriture par des processus non système ou non autorisés.
- Surveiller l'exécution de processus ou de scripts provenant de répertoires inhabituels ou de chemins de tâches système, comme 'C:\Windows\System32\Tasks\'.
- Limiter les droits d'écriture sur les clés de registre système critiques (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\) pour empêcher la persistance non autorisée.

## Incertitudes

- L'attribution de toutes les actions (création de tâches, modifications de registre) est attribuée à 'service_window' (svchost.exe), ce qui rend l'attribution directe de ces actions à l'exécution de l'échantillon incertaine.
- Les modifications de registre dans les chemins de télémétrie (SRUM) et les clés système générales sont des activités de fond de Windows et ne peuvent être interprétées comme une intention malveillante sans contexte supplémentaire.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-T1053
- ID D3FEND absent du cache retiré d'une recommandation : D3-T1053
- ID D3FEND absent du cache retiré d'une recommandation : D3-HARDEN
- ID D3FEND absent du cache retiré d'une recommandation : D3-DETECTION
