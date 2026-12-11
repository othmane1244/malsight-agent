# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T09_archivage.ps1`) qui exécute des opérations de système de fichiers. Il collecte plusieurs fichiers (document1.txt, document2.txt, document3.txt) dans un répertoire temporaire (`C:\travail\collecte`), puis archive l'ensemble de ces données dans un fichier compressé (`C:\travail\collecte.zip`). Aucune activité réseau, de registre ou d'API sensible n'a été observée. L'objectif principal est le regroupement et l'archivage de données.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte de données dans un répertoire de staging | `Création du répertoire : C:\travail\collecte ; Écriture des fichiers : C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Archivage et compression des données collectées | `Création du fichier compressé : C:\travail\collecte.zip` | observé |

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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `Compress-Archive` | collecte | static_string | code : Compress-Archive -Path (Join-Path $Dossier '*') -DestinationPath $Archive -Force |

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
| [T1074](https://attack.mitre.org/techniques/T1074/) | Data Staged | collection | medium | Création du répertoire C:\travail\collecte et écriture de multiples fichiers dans ce répertoire. |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive via Utility | collection | medium | Création du fichier C:\travail\collecte.zip. |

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

- **Détection (Detection)** : Mettre en place des règles de détection (Sysmon, EDR) pour surveiller la création de fichiers compressés (ex:.zip) dans des répertoires de travail ou temporaires, en particulier lorsqu'ils sont créés par des processus comme powershell.exe. (D3-FA)
- **Intégrité et Surveillance (Detection)** : Configurer un File Integrity Monitoring (FIM) sur les répertoires contenant des données sensibles (ex: C:\travail\collecte) pour détecter toute modification ou agrégation de fichiers avant leur archivage. (D3-FIM)
- **Durcissement (Hardening)** : Appliquer le principe du moindre privilège en limitant les permissions d'écriture et de lecture sur les répertoires de données sensibles (ex: C:\travail\collecte) aux seuls utilisateurs et processus qui en ont strictement besoin. (D3-LFP)
- **Prévention (Prevention)** : Mettre en œuvre des mécanismes de Content Filtering pour empêcher l'archivage de données contenant des informations classifiées ou sensibles, même si l'accès au fichier source est réussi. (D3-CF)
- **Prévention (Prevention)** : Configurer des politiques de Content Quarantine pour isoler les données sensibles dès leur création ou leur collecte, empêchant ainsi leur regroupement dans un fichier d'archive. (D3-CQ)

## Incertitudes

- Nom ATT&CK corrigé pour T1074 : « Data Staging » -> « Data Staged » (base officielle)
- Nom ATT&CK corrigé pour T1560.001 : « Archive Collected Data via Utility » -> « Archive via Utility » (base officielle)
