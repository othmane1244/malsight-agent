# Rapport d'analyse : T15_utilisateur.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` |
| MD5 | `26ffba7cdd7026ef60f05e5b85d7d2cd` |
| Type | unknown |
| Taille | 1157 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T15_utilisateur.ps1`) qui exécute des actions de reconnaissance et de manipulation de données. Il a été observé qu'il exécute l'outil système `whoami.exe` pour collecter des informations sur l'utilisateur. De plus, il crée un fichier local (`C:\travail\malsight_t15.txt`) et est associé à des modifications de clés de registre système, notamment dans les zones de télémétrie (SRUM) et de résultats agrégés (TIP). L'attribution des modifications de registre est observée via un processus système (`svchost.exe`), ce qui rend l'intention exacte de ces écritures incertaine.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations sur l'utilisateur système | `Exécution de la commande "C:\Windows\system32\whoami.exe" /all` | observé |
| Création d'un fichier local | `Création du fichier "C:\travail\malsight_t15.txt"` | observé |
| Modification de clés de registre système (Télémétrie et Résultats) | `Écritures observées dans les clés suivantes : HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData` | observé |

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
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | Création du fichier "C:\travail\malsight_t15.txt" |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'écriture de fichiers dans des répertoires non standard ou temporaires (ex: C:\travail\) pour détecter le dépôt d'artefacts.
- Surveiller les modifications ou accès aux clés de registre liées à la télémétrie système (SRUM/Telemetry) et aux résultats agrégés (TIP), car ces zones sont souvent ciblées pour la persistance ou l'exfiltration de données.
- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) fournis pour identifier les artefacts connus.
- Surveiller les appels d'API ou les activités de processus qui accèdent de manière répétée ou non sollicitée aux clés de registre système critiques (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*).

## Incertitudes

- L'attribution des écritures de registre (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*) est attribuée à 'service_window' via 'svchost.exe (2060)', et non directement au processus PowerShell. L'intention de ces modifications de télémétrie est donc incertain

## Affirmations rejetées par le vérificateur

- ID ATT&CK inexistant : T1059.3.1
- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1547.001
