# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui exécute des opérations d'écriture dans le registre de l'utilisateur actuel (HKCU). Il crée et modifie des clés spécifiques sous la racine `HKCU\Software\MalsightTest`. Aucune activité réseau, aucune tâche planifiée, ni aucune autre modification de système de fond n'est attribuée à l'échantillon lui-même. L'activité observée est limitée à la modification de clés de configuration utilisateur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification de clés de registre utilisateur pour la configuration. | `HKCU\Software\MalsightTest, HKCU\Software\MalsightTest\Config` | observé |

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
| [T1547](https://attack.mitre.org/techniques/T1547/) | Boot or Logon Autostart Execution | persistence, privilege-escalation | medium | HKCU\Software\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre utilisateur et système, en particulier celles liées aux notifications Windows et aux tâches planifiées, pour détecter des tentatives de persistance non standard.
- Mettre en place des règles de détection (YARA/Sigma) basées sur les chemins de registre et les clés observées pour identifier les tentatives de modification de configuration système ou de persistance.
- Durcir les permissions sur les chemins de registre critiques (ex: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache) pour limiter l'écriture aux processus non autorisés.
- Bloquer les hachages SHA256 et MD5 identifiés pour prévenir l'exécution de l'échantillon.

## Incertitudes

- L'attribution des modifications de registre sous HKCU\Software\MalsightTest est basée sur l'attribution 'sample_tree' (powershell.exe), ce qui indique que l'échantillon est responsable de ces actions.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-DET
- ID D3FEND absent du cache retiré d'une recommandation : D3-HARD
- ID D3FEND absent du cache retiré d'une recommandation : D3-BLCK
