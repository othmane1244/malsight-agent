# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui exécute plusieurs opérations d'écriture sur le système. Il modifie des clés de registre utilisateur spécifiques (`HKCU\Software\MalsightTest`) et interagit avec plusieurs clés de registre système et de notifications Windows (via `service_window`). Il écrit également dans un fichier de base de données de notifications système. L'activité observée est principalement axée sur la modification de la configuration système et l'établissement de traces de persistance ou de configuration.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création de clés de registre utilisateur personnalisées | `HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config` | observé |
| Modification de clés de registre système et de notifications Windows | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\Setting, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\appType, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\wnsId` | observé |
| Écriture dans un fichier de base de données de notifications | `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | Modification de clés de registre utilisateur et système (ex: HKCU\Software\MalsightTest, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power) |
| [T1547](https://attack.mitre.org/techniques/T1547/) | Boot or Logon Autostart Execution | persistence, privilege-escalation | medium | Modification de clés de registre liées aux tâches planifiées ou aux services système (ex: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo) |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées aux notifications système et aux tâches planifiées, car l'échantillon a écrit plusieurs clés dans ces emplacements.
- Mettre en place des règles de détection (YARA/Sigma) basées sur les chemins de registre et les clés spécifiques observées pour détecter toute réécriture de ces valeurs.
- Durcir les politiques de registre pour limiter l'écriture dans les chemins de configuration utilisateur et système, en particulier ceux liés aux notifications et aux tâches planifiées.
- Surveiller les tentatives de modification des fichiers de base de données de notifications (ex: wpndatabase.db-wal) pour détecter des activités d'écriture non sollicitées.

## Incertitudes

- L'attribution des modifications de clés de registre système et de fichiers de notifications (service_window) est attribuée à des processus système (svchost.exe) et ne peut pas être directement liée à l'intention malveillante de l'échantillon sans contexte supplémentaire.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-T1053
- ID D3FEND absent du cache retiré d'une recommandation : D3-DET
- ID D3FEND absent du cache retiré d'une recommandation : D3-HARD
- ID D3FEND absent du cache retiré d'une recommandation : D3-MON
