# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, a été observé en train de modifier des clés de registre utilisateur (HKCU) sous le chemin `Software\MalsightTest`. Ces modifications sont des écritures de registre qui peuvent être utilisées pour le stockage de données sans fichier (fileless storage) ou pour la persistance. L'analyse dynamique a également capturé plusieurs écritures de registre par des processus système (svchost.exe) concernant la gestion des notifications et des tâches planifiées, mais ces activités ne sont pas directement attribuées à l'exécution de l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification de clés de registre utilisateur pour des tests ou la persistance. | `HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config` | observé |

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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $Cle -Name 'Config' -Value 'mode=test;intervalle=60' -PropertyType String -Force \| Out-Null |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config |
| [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | Fileless Storage | stealth | medium | HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées aux notifications système et aux tâches planifiées, car l'échantillon a écrit plusieurs clés dans ces emplacements.
- Mettre en place des règles de détection (YARA/Sigma) pour identifier la présence des chaînes de registre spécifiques utilisées pour la persistance, notamment : 'HKCU\Software\MalsightTest' et 'HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power'.
- Durcir les politiques de sécurité pour limiter l'écriture de clés de registre dans les chemins de configuration système et utilisateur, en particulier ceux liés aux tâches planifiées (ex: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks).
- Surveiller les modifications des fichiers de base de données de notifications (ex: wpndatabase.db-wal) pour détecter toute altération non sollicitée de ces fichiers système.

## Incertitudes

- Les écritures de registre observées sous `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\...` et `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\...` sont attribuées à des processus système (`svchost.exe`) et ne peuvent être considérées comme des actions directes de l'échantillon, bien qu'elles aient été capturées pendant son exécution.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-T1053
- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
