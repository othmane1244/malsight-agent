# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell qui exécute des opérations de manipulation de fichiers sur le système local. Il crée un répertoire, y place plusieurs fichiers de données distincts, puis archive l'ensemble de ces données dans un fichier compressé. Aucune activité réseau n'a été observée. L'objectif principal des actions observées est le regroupement et l'archivage de données collectées.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de travail et de fichiers de données | `Création du répertoire : C:\travail\collecte ; Création des fichiers : C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Archivage des données collectées | `Création du fichier compressé : C:\travail\collecte.zip` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` | fichier |
| md5 | `6024d633dd165c894da09e563f5f7da5` | fichier |
| file_path | `C:\travail\collecte` | extraction |
| file_path | `C:\travail\collecte.zip` | extraction |
| file_path | `C:\travail\collecte\` | extraction |
| file_path | `C:\travail\collecte\document1.txt` | extraction |
| file_path | `C:\travail\collecte\document2.txt` | extraction |
| file_path | `C:\travail\collecte\document3.txt` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1560](https://attack.mitre.org/techniques/T1560/) | Archive Collected Data | collection | rule | high | règle R-T1560-archive : C:\travail\collecte.zip (powershell.exe (7900)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1074](https://attack.mitre.org/techniques/T1074/) | Data Staged | collection | medium | Collecte de données dans C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt avant l'archivage. |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-FE File Encryption](https://d3fend.mitre.org/technique/d3f:FileEncryption/) | Harden | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-FA File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) | Detect | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-FIM File Integrity Monitoring](https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/) | Detect | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-CF Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/) | Isolate | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-CM Content Modification](https://d3fend.mitre.org/technique/d3f:ContentModification/) | Isolate | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-CQ Content Quarantine](https://d3fend.mitre.org/technique/d3f:ContentQuarantine/) | Isolate | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-LFP Local File Permissions](https://d3fend.mitre.org/technique/d3f:LocalFilePermissions/) | Isolate | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-RFAM Remote File Access Mediation](https://d3fend.mitre.org/technique/d3f:RemoteFileAccessMediation/) | Isolate | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-DF Decoy File](https://d3fend.mitre.org/technique/d3f:DecoyFile/) | Deceive | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-FEV File Eviction](https://d3fend.mitre.org/technique/d3f:FileEviction/) | Evict | File |
| [T1560](https://attack.mitre.org/techniques/T1560/) | [D3-RF Restore File](https://d3fend.mitre.org/technique/d3f:RestoreFile/) | Restore | File |

## Recommandations

- Mettre en place une détection basée sur l'analyse de contenu (D3-FA) pour surveiller la création d'archives compressées (ex:.zip) contenant plusieurs fichiers provenant de répertoires de travail (comme C:\travail\collecte.zip).
- Implémenter un suivi d'intégrité des fichiers (D3-FIM) sur les répertoires de travail (ex: C:\travail\) pour détecter la création ou la modification de structures de dossiers contenant des données collectées (ex: C:\travail\collecte\).
- Durcir les permissions locales de fichiers (D3-LFP) en limitant les droits d'écriture et d'exécution des processus non essentiels dans les répertoires de travail utilisateurs (ex: C:\travail\), afin de prévenir l'archivage de données collectées par des processus comme powershell.exe (7900).
- Surveiller les appels de processus (via Sysmon ou équivalent) qui utilisent des outils de compression ou d'archivage (comme les commandes ZIP ou les fonctions de PowerShell) pour détecter les tentatives de regroupement de données (T1560).

## Incertitudes

- Le contenu des fichiers créés (document1.txt, document2.txt, document3.txt) n'est pas visible, mais leur création indique une phase de collecte de données.
- L'intention de l'archivage (C:\travail\collecte.zip) est déduite de la séquence des événements (collecte -> compression) et pourrait être une préparation à une exfiltration future.
