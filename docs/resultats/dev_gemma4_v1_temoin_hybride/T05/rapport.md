# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui exécute des modifications de registre. Il écrit des clés de configuration dans le registre utilisateur actuel (HKCU) sous la branche `MalsightTest`. Les autres observations de registre et de fichiers sont attribuées à des processus système Windows (svchost.exe) et ne représentent pas des actions de l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification du registre pour établir des clés de configuration utilisateur. | `HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | Modification des clés de registre HKCU\Software\MalsightTest et HKCU\Software\MalsightTest\Config. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications de clés de registre spécifiques utilisées pour la persistance, notamment les chemins suivants : HKCU\Software\MalsightTest, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power, et HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D\DynamicInfo (Détection : Sysmon Event ID 13 - RegistryValueWrite).
- Mettre en place des règles de détection pour les écritures de fichiers dans les chemins suivants : C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal (Détection : Sysmon Event ID 11 - FileCreate).
- Durcir les permissions sur les clés de registre de notifications et de tâches planifiées pour limiter l'écriture aux processus système légitimes, empêchant ainsi les modifications non autorisées (Durcissement : GPO/ACLs).
- Bloquer les hachages SHA256 (5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e) et MD5 (abd04bcc990942fbf87ef91ba187bc1e) au niveau de l'antivirus ou de la solution EDR (Remédiation : Hashing/Signature Blocking).

## Incertitudes

- Les observations de registre et de fichiers concernant les notifications système (PushNotifications, wpndatabase.db-wal) et la cache des tâches planifiées sont attribuées à des processus système (svchost.exe) et ne sont pas des actions de l'échantillon. Il est incertain si l'échantillon a interagi avec ces systèmes ou s'il s'agit d'une activité de fond du système d'exploitation.
