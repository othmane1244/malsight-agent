# Rapport d'analyse : T15_utilisateur.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` |
| MD5 | `26ffba7cdd7026ef60f05e5b85d7d2cd` |
| Type | unknown |
| Taille | 1157 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T15_utilisateur.ps1`) qui exécute des commandes système pour collecter des informations sur l'environnement d'exécution et écrit ensuite des données dans un fichier local. Il interagit également avec plusieurs clés de registre système liées à la télémétrie et aux résultats agrégés de Windows, bien que ces interactions soient attribuées à des processus système de fond (`svchost.exe`).

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations sur l'utilisateur et le système | `L'exécution de la commande "C:\Windows\system32\whoami.exe" /all par le processus powershell.exe (4020).` | observé |
| Écriture de données dans un fichier local | `Création ou écriture dans le fichier "C:\travail\malsight_t15.txt" par le processus powershell.exe (4020).` | observé |
| Interaction avec les clés de registre de télémétrie système | `Lecture/Écriture de clés telles que "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime", "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData", et "HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data" par le processus svchost.exe (2060).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` | fichier |
| md5 | `26ffba7cdd7026ef60f05e5b85d7d2cd` | fichier |
| file_path | `C:\travail\malsight_t15.txt` | extraction |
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
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | execution | medium | Exécution de "C:\Windows\system32\whoami.exe" /all. |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | Création du fichier "C:\travail\malsight_t15.txt". |
| [T1547](https://attack.mitre.org/techniques/T1547/) | Boot or Logon Autostart Execution | persistence, privilege-escalation | medium | Lecture/Écriture de clés de registre système (ex: "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime"). |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'écriture ou la modification des clés de registre spécifiques liées à la télémétrie et aux résultats agrégés de Windows, notamment : HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex, HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData, et HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data. (Détection)
- Surveiller la création de fichiers dans le chemin C:\travail\, en particulier le fichier C:\travail\malsight_t15.txt. (Détection)
- Mettre en place des signatures de hachage (SHA256 et MD5) pour détecter les fichiers correspondant aux valeurs : 636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08 et 26ffba7cdd7026ef60f05e5b85d7d2cd. (Détection)
- Effectuer une analyse de comportement pour détecter toute tentative d'écriture ou de modification de clés de registre système ou utilisateur non sollicitées, en particulier celles liées aux mécanismes de télémétrie (SRUM, TIP).

## Incertitudes

- Le but exact de l'écriture des clés de registre de télémétrie (SRUM) n'est pas clair, mais l'activité est observée sur des clés système.
- Le contenu du fichier "C:\travail\malsight_t15.txt" n'est pas fourni, ce qui empêche de déterminer sa nature.
