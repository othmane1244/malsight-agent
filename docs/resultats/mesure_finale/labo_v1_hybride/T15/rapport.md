# Rapport d'analyse : T15_utilisateur.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` |
| MD5 | `26ffba7cdd7026ef60f05e5b85d7d2cd` |
| Type | unknown |
| Taille | 1157 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, exécute des actions de collecte d'informations système et modifie des clés de registre liées à la télémétrie Windows. Les comportements observés incluent l'exécution de `whoami.exe` pour déterminer l'identité de l'utilisateur, la création d'un fichier local, et plusieurs écritures dans des clés de registre système (SRUM et TIP) gérées par des processus système.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations d'identité système | `Exécution de l'outil système : "C:\Windows\system32\whoami.exe" /all` | observé |
| Création d'un fichier local | `Création du fichier : C:\travail\malsight_t15.txt` | observé |
| Modification de clés de registre de télémétrie et de résultats agrégés | `Écritures dans les clés suivantes : HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex ; HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData` | observé |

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
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | execution | medium | Exécution de "C:\Windows\system32\whoami.exe" /all |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | Création du fichier : C:\travail\malsight_t15.txt |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées à la télémétrie système (SRUM) : Mettre en place des règles de détection (Sysmon/EDR) pour alerter sur toute écriture ou modification des clés suivantes : `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\BatteryIdTable`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\CompositeBatteryData`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\LastLongTermEventTime`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\MaxBatteryIndex`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Telemetry\SerializedStateData` et `HKLM\SYSTEM\SOFTWARE\Microsoft\TIP\AggregateResults\data`. (Détection)
- Surveiller la création de fichiers dans les répertoires utilisateurs non standard : Déployer des règles de détection pour alerter sur la création de fichiers portant des noms suspects ou des extensions non attendues dans des chemins comme `C:\travail\`. (Détection)
- Mettre en place une surveillance des hachages connus : Intégrer les hachages suivants dans les systèmes de détection (YARA/Sigma/EDR) pour bloquer ou alerter sur l'exécution de l'échantillon : SHA256 `636eb716c425c1123f6e9d235da11c089859cc35f8f9ba06d2b6bb446dc33f08` et MD5 `26ffba7cdd7026ef60f05e5b85d7d2cd`. (Détection)
- Durcissement des permissions de registre : Réviser les permissions de modification sur les clés de registre système critiques (comme celles de la télémétrie) pour limiter l'écriture aux processus système légitimes uniquement, afin de prévenir les modifications non autorisées. (Durcissement)

## Incertitudes

- L'attribution des modifications de registre (SRUM et TIP) à l'échantillon est indirecte. Bien que les écritures soient observées, elles sont attribuées à 'svchost.exe (2060)' dans le contexte d'un 'service_window', ce qui rend l'intention directe de l'échantillon pour ces modifications incertaine.
