# Rapport d'analyse : T16_profil_powershell.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `afc924e9da8688254d77e10b14b1f8529f2a6848acd7a52c91121e4a1fa63fad` |
| MD5 | `5c4fb521e07eb82472f5e2a5245c90fd` |
| Type | unknown |
| Taille | 1393 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T16_profil_powershell.ps1`) qui exécute des actions de configuration de profil. Il est observé qu'il écrit des fichiers de profil PowerShell dans le répertoire utilisateur. De plus, l'exécution de l'échantillon déclenche des modifications de clés de registre système, notamment dans les zones de télémétrie (SRUM) et les résultats agrégés (TIP), attribuées à des processus système (svchost.exe). Aucune activité réseau n'a été observée.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et écriture de fichiers de profil PowerShell | `Le processus powershell.exe (7640) écrit des fichiers dans le répertoire utilisateur, spécifiquement : C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell et C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1.` | observé |
| Modification de clés de registre système de télémétrie et de résultats agrégés | `Des modifications de registre sont observées sur des clés système, attribuées à svchost.exe (2060) : HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex, et HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData.` | observé |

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

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | Windows Management Instrumentation Event Subscription | privilege-escalation, persistence | medium | L'écriture d'un fichier de profil PowerShell (Microsoft.PowerShell_profile.ps1) |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des fichiers de profil PowerShell (ex: Microsoft.PowerShell_profile.ps1) pour détecter toute création ou modification non autorisée, car ces scripts peuvent être utilisés pour l'exécution de commandes persistantes.
- Mettre en place une surveillance des écritures de registre sur les clés de télémétrie système (SRUM) pour détecter toute tentative de modification ou d'ajout de données non standard.
- Utiliser des signatures basées sur les hachages (SHA256 et MD5) pour bloquer l'exécution de l'échantillon si ces hachages sont connus pour être malveillants.
- Surveiller les chemins d'accès aux documents utilisateur (ex: C:\Users\WDAGUtilityAccount\Documents\WindowsPowerShell) pour détecter l'écriture de scripts ou de fichiers suspects.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1059.001
