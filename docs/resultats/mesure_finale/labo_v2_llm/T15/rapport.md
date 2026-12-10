# Rapport d'analyse : T15_utilisateur.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` |
| MD5 | `26ffba7cdd7026ef60f05e5b85d7d2cd` |
| Type | unknown |
| Taille | 1157 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T15_utilisateur.ps1`), exécute des actions de reconnaissance et d'écriture de données sur le système. Il commence par collecter des informations sur l'utilisateur et le système en exécutant `whoami.exe`. Il crée ensuite un fichier local (`C:\travail\malsight_t15.txt`). Enfin, il accède et modifie plusieurs clés de registre liées à la télémétrie système (SRUM), ce qui indique une interaction avec les mécanismes de suivi d'état du système d'exploitation.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations sur l'utilisateur et le système (Discovery) | `process kind, value: "C:\Windows\system32\whoami.exe" /all` | observé |
| Création d'un fichier local | `file kind, value: C:\travail\malsight_t15.txt` | observé |
| Accès et modification de clés de registre de télémétrie système (SRUM) | `registry kind, value: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime` | observé |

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
| [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery | discovery | medium | process kind, value: "C:\Windows\system32\whoami.exe" /all |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'écriture de fichiers dans des répertoires non standard ou temporaires (ex: C:\travail\) pour détecter le dépôt d'artefacts.
- Surveiller les modifications ou accès aux clés de registre liées à la télémétrie système (SRUM/Telemetry) et aux résultats agrégés (TIP), car ces zones sont souvent ciblées pour la persistance ou l'exfiltration de données.
- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) fournis pour identifier les artefacts connus.
- Surveiller les appels d'API ou les activités de processus qui accèdent de manière répétée ou non sollicitée aux clés de registre système critiques (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\*).

## Incertitudes

- L'interaction avec les clés de registre de télémétrie (SRUM) est observée via `service_window` (svchost.exe), mais la raison exacte de cette lecture/écriture (si elle est initiée par l'échantillon ou si elle fait partie d'un processus système normal) n'est pas clairement établie.
