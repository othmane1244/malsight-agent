# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui exécute des modifications de registre ciblées. Il écrit des valeurs dans des clés de registre utilisateur (`HKCU`) associées à un test de type 'MalsightTest', ce qui est une forme de persistance ou de configuration de test. De plus, l'analyse dynamique révèle des modifications de registre et de fichiers système (TaskCache, notifications) qui ne sont pas directement attribuées à l'exécution du script, mais qui sont observées dans le contexte de l'exécution du processus.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification de clés de registre utilisateur pour des tests de configuration. | `HKCU\Software\MalsightTest` | observé |
| Modification de clés de registre utilisateur pour des tests de configuration. | `HKCU\Software\MalsightTest\Config` | observé |
| Modification de fichiers de base de données système. | `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal` | observé |
| Modification de clés de registre système liées aux tâches planifiées et aux notifications. | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A22` | observé |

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

- Aucune.

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre spécifiques liées aux tests ou aux notifications système (ex: HKCU\Software\MalsightTest, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power). (D3-REGISTRY_MONITORING)
- Mettre en place des règles de détection (Sysmon/Sigma) pour bloquer l'écriture de données dans les chemins de fichiers de base de données système sensibles, tels que C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal. (D3-FILE_INTEGRITY)
- Durcir les politiques de gestion des tâches planifiées pour limiter l'écriture de tâches dans le cache système (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks). (D3-TASK_HARDENING)
- Bloquer les hachages connus (sha256: 5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e, md5: abd04bcc990942fbf87ef91ba187bc1e) au niveau de l'antivirus ou de la solution EDR. (D3-HASH_BLOCKING)

## Incertitudes

- Aucune signalée.
