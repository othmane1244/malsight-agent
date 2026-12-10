# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui interagit avec le Registre Windows. Il écrit des données de configuration dans des clés utilisateur spécifiques (`HKCU\Software\MalsightTest`). L'analyse révèle également des interactions système de fond (observées via `service_window`) avec des composants Windows tels que le système de notifications et le cache des tâches planifiées. L'activité principale de l'échantillon est la modification de clés de registre utilisateur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification de clés de registre utilisateur pour stocker des données de configuration. | `HKCU\Software\MalsightTest (Registry, sample_tree, powershell.exe (8172)); HKCU\Software\MalsightTest\Config (Registry, sample_tree, powershell.exe (8172))` | observé |
| Interaction avec des composants système Windows (activité de fond). | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo (Registry, service_window, svchost.exe (1448)); C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal (File, service_window, svchost.exe (4560)); HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power (Registry, service_window, svchost.exe (4560))` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` | fichier |
| md5 | `abd04bcc990942fbf87ef91ba187bc1e` | fichier |
| registry_key | `HKCU\Software\MalsightTest` | extraction |
| registry_key | `HKCU\Software\MalsightTest\Config` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\Setting` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\appType` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\wnsId` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |
| file_path | `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal` | extraction |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | HKCU\Software\MalsightTest (Registry, sample_tree, powershell.exe (8172)) |
| [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | Fileless Storage | stealth | medium | HKCU\Software\MalsightTest (Registry, sample_tree, powershell.exe (8172)) |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre utilisateur (HKCU) et système (HKLM) qui concernent les notifications Windows ou les chemins d'application non standard, en particulier celles liées à `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\`.
- Mettre en place une surveillance de l'intégrité des fichiers (FIM) sur les chemins d'application critiques, notamment `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal`, pour détecter toute modification ou création inattendue.
- Intégrer les hachages SHA256 (`5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e`) et MD5 (`abd04bcc990942fbf87ef91ba187bc1e`) dans les listes de blocage (blacklist) des systèmes de sécurité.
- Surveiller les tentatives d'écriture de clés de registre dans des chemins non standard ou des clés de configuration de services système, comme `HKCU\Software\MalsightTest`.

## Incertitudes

- Le but de la création des clés de registre 'MalsightTest' n'est pas déterminé par les données fournies.
- L'interaction avec les clés de notifications et de tâches planifiées (service_window) est observée mais son lien causal avec l'exécution de l'é
