# Rapport d'analyse : T16_profil_powershell.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad` |
| MD5 | `5c4fb521e07eb82472f5e2a5245c90fd` |
| Type | unknown |
| Taille | 1393 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T16_profil_powershell.ps1`) qui écrit un fichier de profil PowerShell dans le répertoire utilisateur. L'analyse dynamique révèle également plusieurs écritures de registre système (SRUM et TIP) attribuées à des processus système (`svchost.exe`), indiquant une activité de fond de Windows, mais ces écritures ne sont pas directement initiées par le processus de l'échantillon. L'action principale observée est la création d'un point de persistance potentiel via un fichier de profil.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un fichier de profil PowerShell | `Le script écrit le fichier `C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1` dans le répertoire utilisateur.` | observé |
| Modification de clés de registre système de télémétrie | `Des écritures de registre sont observées sur des clés liées à la télémétrie système (SRUM) et aux résultats agrégés (TIP), notamment : `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex`, et `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData`.` | observé |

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

- Surveiller les modifications des fichiers de profil PowerShell (ex: Microsoft.PowerShell_profile.ps1) pour détecter toute création ou modification non autorisée, car ces scripts peuvent être utilisés pour l'exécution de commandes persistantes.
- Mettre en place une surveillance des écritures de registre sur les clés de télémétrie système (SRUM) pour détecter toute tentative de modification ou d'ajout de données non standard.
- Utiliser des signatures basées sur les hachages (SHA256 et MD5) pour bloquer l'exécution de l'échantillon si ces hachages sont connus pour être malveillants.
- Surveiller les chemins d'accès aux documents utilisateur (ex: C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell) pour détecter l'écriture de scripts ou de fichiers suspects.

## Incertitudes

- Les écritures de registre observées (SRUM/TIP) sont attribuées à `svchost.exe` et ne sont pas directement liées au processus de l'échantillon, ce qui rend difficile de déterminer si l'échantillon a indirectement déclenché ces modifications ou si elles représentent une activité système de fond indépendante.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1547.001
