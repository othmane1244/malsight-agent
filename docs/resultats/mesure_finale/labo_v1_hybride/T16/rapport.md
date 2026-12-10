# Rapport d'analyse : T16_profil_powershell.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad` |
| MD5 | `5c4fb521e07eb82472f5e2a5245c90fd` |
| Type | unknown |
| Taille | 1393 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T16_profil_powershell.ps1`) qui a été exécuté par `powershell.exe`. L'activité principale observée est la création de répertoires et de fichiers de profil utilisateur dans le dossier Documents. Parallèlement, des modifications de registre sont observées, mais elles sont attribuées à des processus système (`svchost.exe`) et concernent des clés de télémétrie système (SRUM et TIP), et ne sont pas directement initiées par l'exécution de l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création de fichiers de profil utilisateur PowerShell | `C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1` | observé |
| Modification de clés de registre de télémétrie système | `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad` | fichier |
| md5 | `5c4fb521e07eb82472f5e2a5245c90fd` | fichier |
| file_path | `C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell` | extraction |
| file_path | `C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData` | extraction |
| registry_key | `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data` | extraction |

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

- Surveiller les modifications des chemins de profil PowerShell spécifiques (ex: C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1) pour détecter l'ajout de scripts non autorisés (Détection Sysmon/YARA).
- Mettre en place une surveillance des écritures sur les clés de registre de télémétrie (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*) pour détecter toute modification non initiée par des processus système légitimes (Détection Sysmon/Audit).
- Durcir les permissions sur les clés de registre de télémétrie (SRUM) pour limiter l'écriture aux processus système de confiance uniquement (Durcissement/GPO).
- Surveiller l'exécution de scripts PowerShell et les modifications de profil pour détecter les tentatives de persistance via des fichiers de profil (Détection Sysmon/Script Block Logging).
- Intégrer les hachages SHA256 (afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad) et MD5 (5c4fb521e07eb82472f5e2a5245c90fd) dans les systèmes de détection (YARA/Sigma) pour une détection immédiate des artefacts (Détection).
- Surveiller les tentatives d'accès ou de modification des chemins de documents utilisateur pour détecter le dépôt de fichiers de scripts (Détection Sysmon).

## Incertitudes

- L'attribution des modifications de registre (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*) est attribuée à `service_window` (svchost.exe) et ne peut être confirmée comme étant une action directe de l'échantillon, bien qu'elle soit observée pendant son exécution.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1547.001 (aucune valeur reconnaissable)
