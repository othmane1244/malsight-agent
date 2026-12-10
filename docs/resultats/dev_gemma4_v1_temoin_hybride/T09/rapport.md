# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T09_archivage.ps1`), exécute des actions de préparation de données. Il crée un répertoire de travail, y écrit plusieurs fichiers de type document, puis archive l'ensemble de ces fichiers dans un fichier ZIP. L'objectif principal observé est la collecte et la compression de données, ce qui est une étape typique de préparation à l'exfiltration.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de collecte de données | `C:\travail\collecte (kind: file, value: "C:\travail\collecte", attribution: "sample_tree", process: "powershell.exe (7900)")` | observé |
| Écriture de fichiers de données dans le répertoire de collecte | `C:\travail\collecte\document1.txt (kind: file, value: "C:\travail\collecte\document1.txt", attribution: "sample_tree", process: "powershell.exe (7900)")
C:\travail\collecte\document2.txt (kind: file, value: "C:\travail\collecte\document2.txt", attribution: "sample_tree", process: "powershell.exe (7900)")
C:\travail\collecte\document3.txt (kind: file, value: "C:\travail\collecte\document3.txt", attribution: "sample_tree", process: "powershell.exe (7900)")` | observé |
| Compression des données collectées en un fichier ZIP | `C:\travail\collecte.zip (kind: file, value: "C:\travail\collecte.zip", attribution: "sample_tree", process: "powershell.exe (7900)")` | observé |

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
| [T1074](https://attack.mitre.org/techniques/T1074/) | Data Staged | collection | medium | Création du répertoire C:\travail\collecte et écriture de multiples fichiers dedans. |
| [T1591](https://attack.mitre.org/techniques/T1591/) | Gather Victim Org Information | reconnaissance | medium | Écriture de fichiers nommés document1.txt, document2.txt, document3.txt dans le répertoire C:\travail\collecte. |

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

- **Détection (Sysmon/Sigma/YARA):** Surveiller la création de fichiers compressés (ex:.zip,.rar) dans des répertoires de travail ou des répertoires temporaires, surtout si ces archives contiennent un grand nombre de fichiers sources distincts. Détecter l'utilisation de commandes de compression (ex: `Compress-Archive` en PowerShell) ciblant des répertoires contenant des données sensibles. (D3-FA)
- **Durcissement (ACL/GPO):** Appliquer le principe du moindre privilège en limitant les droits d'écriture et de lecture sur les répertoires contenant des données sensibles (comme `C:\travail\collecte\`). Les utilisateurs ne devraient avoir le droit d'accéder qu'aux données strictement nécessaires à leur tâche. (D3-LFP)
- **Détection (FIM):** Mettre en place une surveillance d'intégrité des fichiers (FIM) sur les répertoires de données critiques. Toute modification, ajout ou suppression de fichiers dans des chemins comme `C:\travail\collecte\` doit générer une alerte. (D3-FIM)
- **Remédiation/Prévention:** Si des données classifiées sont manipulées, envisager des solutions de filtrage de contenu (DLP) pour inspecter le contenu des fichiers avant qu'ils ne soient compressés ou transférés, afin de détecter et de bloquer les informations sensibles. (D3-CF)

## Incertitudes

- Aucune incertitude significative. Toutes les actions (création de fichiers et de répertoires) sont clairement observées et attribuées au processus powershell.exe (7900) dans le cadre de l'exécution de l'échantillon.
- Nom ATT&CK corrigé pour T1074 : « Data Staging » -> « Data Staged » (base officielle)
- Nom ATT&CK corrigé pour T1591 : « Gather Victim Identity Information » -> « Gather Victim Org Information » (base officielle)
