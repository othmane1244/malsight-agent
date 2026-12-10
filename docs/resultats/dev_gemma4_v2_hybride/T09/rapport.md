# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T09_archivage.ps1`), exécute des actions de préparation de données (staging) en créant un répertoire, y écrivant plusieurs fichiers de données simulées, puis compressant l'ensemble de ces fichiers dans une archive ZIP. Aucune activité réseau, de registre ou d'API système n'a été observée. Le comportement principal est l'accumulation et l'archivage de données, techniques souvent associées à la préparation d'une exfiltration de données.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de staging pour la collecte de données. | `C:\travail\collecte` | observé |
| Écriture de plusieurs fichiers de données dans le répertoire de staging. | `C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Compression et archivage des fichiers collectés en un seul paquet. | `C:\travail\collecte.zip` | observé |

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
| [T1027.015](https://attack.mitre.org/techniques/T1027/015/) | Compression | stealth | medium | C:\travail\collecte.zip |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive via Utility | collection | medium | C:\travail\collecte.zip |
| [T1036.008](https://attack.mitre.org/techniques/T1036/008/) | Masquerade File Type | stealth | low | C:\travail\collecte.zip |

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

- **Détection de l'archivage de données (T1560)** : Mettre en place des règles de détection (Sysmon/Sigma) pour surveiller la création de fichiers compressés (ex:.zip) dans des répertoires non standard ou la création de multiples fichiers dans un même répertoire en peu de temps. (D3-FIM)
- **Analyse des contenus archivés (T1560)** : Implémenter des mécanismes d'analyse des fichiers (D3-FA) pour inspecter le contenu des archives créées (comme C:\travail\collecte.zip) avant qu'elles ne soient utilisées ou déplacées, afin de détecter des données sensibles ou des signatures malveillantes.
- **Durcissement des permissions de répertoires (T1560)** : Appliquer le principe du moindre privilège en restreignant les droits d'écriture (D3-LFP) sur les répertoires de travail utilisateur (ex: C:\travail\) pour empêcher l'accumulation de données collectées par l'échantillon.
- **Filtrage des données sensibles (T1560)** : Mettre en place des politiques de filtrage de contenu (D3-CF) pour empêcher la collecte et l'archivage de types de données spécifiques (ex: fichiers contenant des identifiants ou des données PII) dans des répertoires temporaires.

## Incertitudes

- Le but réel des fichiers collectés (document1.txt, document2.txt, document3.txt) n'est pas déterminé. Il est incertain si ces fichiers représentent des données sensibles ou des données simulées.
- L'échantillon ne montre aucune tentative d'exfiltration
