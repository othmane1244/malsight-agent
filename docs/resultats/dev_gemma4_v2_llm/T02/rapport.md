# Rapport d'analyse : T02_tache_planifiee.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `cc7ed63f0672353ffeaf5dbc1b7a6e5ffe70858c5c433feeda6b401cdfaba47b` |
| MD5 | `179a3d0948ee1f3502db8a063b4eeed8` |
| Type | unknown |
| Taille | 1119 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T02_tache_planifiee.ps1`), n'a pas d'appels API ou d'imports statiques visibles. L'analyse dynamique montre que l'activité observée est entièrement centrée sur la manipulation du planificateur de tâches de Windows (Task Scheduler). Ces actions (écriture de clés de registre et création de fichiers) sont attribuées à un processus système (`svchost.exe`) et consistent en la création ou la modification de structures de tâches planifiées, y compris des chemins de fichiers et des clés de registre spécifiques au cache des tâches.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et modification de tâches planifiées de Windows | `L'échantillon est associé à des écritures multiples dans le cache des tâches de registre, indiquant la définition de tâches spécifiques.` | inféré |
| Déploiement d'un fichier de tâche dans le système | `Un fichier est écrit dans le répertoire des tâches système, et des clés de registre associées sont créées pour référencer ce fichier.` | inféré |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `cc7ed63f0672353ffeaf5dbc1b7a6e5ffe70858c5c433feeda6b401cdfaba47b` | fichier |
| md5 | `179a3d0948ee1f3502db8a063b4eeed8` | fichier |
| file_path | `C:\Windows\System32\Tasks\MalsightTest` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Plain\{7497102D-8538-4CE3-BADF-E83613BEE80F}` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Actions` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\DynamicInfo` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Hash` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Path` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Schema` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Triggers` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\URI` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest\Id` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest\Index` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest\SD` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `New-ScheduledTaskAction` | persistance | static_string | code : $action  = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\notepad.exe') |
| `New-ScheduledTaskTrigger` | persistance | static_string | code : $trigger = New-ScheduledTaskTrigger -Once -At ([datetime]'2099-01-01T00:00:00') |
| `Register-ScheduledTask` | persistance | static_string | code : Register-ScheduledTask -TaskName $Nom -Action $action -Trigger $trigger -Force \| Out-Null |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Scheduled Task | execution, persistence, privilege-escalation | medium | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Actions, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{7497102D-8538-4CE3-BADF-E83613BEE80F}\Triggers, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre associées aux tâches planifiées (TaskCache) pour détecter toute création ou modification non autorisée. (D3-REGISTRY_MONITORING)
- Appliquer le principe du moindre privilège pour limiter les utilisateurs et les processus capables de créer ou de modifier des tâches planifiées système (T1053.12).
- Utiliser des règles de détection (ex: Sysmon) pour alerter sur l'écriture de données dans les chemins de registre suivants : HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\*.
- Nettoyer les IOCs identifiés : supprimer le fichier 'C:\Windows\System32\Tasks\MalsightTest' et toutes les clés de registre associées aux tâches planifiées listées dans les données d'échantillon.

## Incertitudes

- L'attribution de toutes les observations dynamiques est faite à `service_window` (via `svchost.exe (1448)`), et non directement au processus de l'échantillon. Il est incertain si l'échantillon a déclenché cette activité ou si elle est une activité de fond du système.
- Preuve non retrouvée dans le dossier de cas (L'échantillon est associé à des écritures multiples dans le cache des tâches de registre, indiquant la définition de tâches spécifiques.) : « Création et modification de tâches planifiées de Windows »
- Preuve non retrouvée dans le dossier de cas (Un fichier est écrit dans le répertoire des tâches système, et des clés de registre associées sont créées pour référencer ce fichier.) : « Déploiement d'un fichier de tâche dans le système »
