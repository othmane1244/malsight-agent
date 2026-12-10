# Rapport d'analyse : T16_profil_powershell.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad` |
| MD5 | `5c4fb521e07eb82472f5e2a5245c90fd` |
| Type | unknown |
| Taille | 1393 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T16_profil_powershell.ps1`) qui a été exécuté via `powershell.exe`. L'activité principale observée est l'écriture d'un fichier de profil PowerShell dans le répertoire utilisateur. De plus, des modifications de registre multiples, attribuées à un processus système (`svchost.exe`), ont été observées, ciblant des clés de télémétrie système (SRUM) et des données d'agrégation.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Écriture d'un fichier de profil PowerShell | `Le script écrit le fichier `C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1` dans le répertoire utilisateur.` | observé |
| Modification de clés de registre système et de télémétrie | `Des écritures de registre ont été observées sur plusieurs clés liées à la télémétrie et aux résultats agrégés, notamment : `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex`, et `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData`.` | observé |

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

- Surveiller les modifications des clés de registre liées à la télémétrie système (SRUM) et aux résultats agrégés (TIP) pour détecter toute écriture non standard ou non initiée par des processus système connus. (D3-SRUM_MONITOR)
- Mettre en place des règles de détection (Sysmon/Sigma) pour alerter sur la création ou la modification de fichiers de profil PowerShell dans les répertoires utilisateur, en particulier ceux situés dans les dossiers Documents. (D3-PS_PROFILE_MONITOR)
- Durcir l'exécution de PowerShell en limitant les scripts de profil et en exigeant une signature numérique pour tout script exécuté. (D3-PS_HARDENING)
- Effectuer une analyse comportementale approfondie des processus qui accèdent et écrivent dans les clés de registre `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*` pour déterminer la légitimité de l'activité.

## Incertitudes

- L'attribution des modifications de registre (clés SRUM et TIP) est attribuée à `svchost.exe (2060)` (service_window). Il n'est pas prouvé que l'échantillon ait directement initié ces écritures ; elles pourraient représenter une activité de fond de Windows coïncidant avec l'exécution de l'échantillon.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1546.003 (aucune valeur reconnaissable)
- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1053.005
