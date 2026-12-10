# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui interagit avec le Registre Windows. Son comportement principal observé est la création et la modification de clés de registre sous `HKCU\Software\MalsightTest` et `HKCU\Software\MalsightTest\Config`. Aucune activité réseau n'a été observée. L'analyse des observations de fond de Windows (service_window) montre également des modifications de clés système liées aux notifications et au planificateur de tâches, mais ces actions ne sont pas attribuées au script lui-même.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des clés de registre utilisateur pour la persistance ou la configuration. | `HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config` | observé |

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
| [T1137.002](https://attack.mitre.org/techniques/T1137/002/) | Office Test | persistence | medium | HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | HKCU\Software\MalsightTest\Config, HKCU\Software\MalsightTest |
| [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | Fileless Storage | stealth | medium | HKCU\Software\MalsightTest\Config, HKCU\Software\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre spécifiques listées (ex: HKCU\Software\MalsightTest, HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power) pour détecter toute écriture non sollicitée ou la création de ces clés par des processus non identifiés.
- Mettre en place des règles de détection (Sysmon/YARA) pour surveiller la présence ou la modification des fichiers et chemins spécifiques, notamment C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal et les clés de registre liées au cache des tâches planifiées (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks).
- Durcir les politiques de sécurité pour limiter les droits d'écriture dans les chemins de registre système critiques (HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\...) pour empêcher la modification de configurations système par des applications non autorisées.
- Effectuer une analyse de la provenance des artefacts (hashes SHA256: 5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e, MD5: abd04bcc990942fbf87ef91ba187bc1e) pour déterminer leur rôle légitime dans l'environnement de l'entreprise.

## Incertitudes

- Les modifications de clés de registre système (ex: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache...) sont attribuées à 'service_window' (svchost.exe) et ne peuvent être considérées comme des actions directes de l'échantillon.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-HARD
