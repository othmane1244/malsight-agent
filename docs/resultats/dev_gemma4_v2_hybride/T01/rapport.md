# Rapport d'analyse : T01_persistance_run.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` |
| MD5 | `a28653ca8cf8274a353b629a62c4d1b6` |
| Type | unknown |
| Taille | 2146 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T01_persistance_run.ps1`) qui exécute plusieurs actions de type persistance et de communication réseau. Il établit une persistance en modifiant une clé de registre de démarrage utilisateur. Il dépose également un fichier local et interagit avec un domaine spécifique, suggérant une phase de reconnaissance ou de communication C2.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de la persistance système | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | observé |
| Création d'un fichier local | `C:\travail\malsight_test.txt` | observé |
| Interaction avec un domaine externe | `test.malsight.lab` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` | fichier |
| md5 | `a28653ca8cf8274a353b629a62c4d1b6` | fichier |
| domain | `test.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_test.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | rule | high | règle R-T1547.001-registre : HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest (powershell.exe (7552)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | command-and-control | medium | test.malsight.lab |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-FE File Encryption](https://d3fend.mitre.org/technique/d3f:FileEncryption/) | Harden | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-DA Dynamic Analysis](https://d3fend.mitre.org/technique/d3f:DynamicAnalysis/) | Detect | Executable File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-EFA Emulated File Analysis](https://d3fend.mitre.org/technique/d3f:EmulatedFileAnalysis/) | Detect | Executable File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-FA File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) | Detect | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-FIM File Integrity Monitoring](https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/) | Detect | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-SICA System Init Config Analysis](https://d3fend.mitre.org/technique/d3f:SystemInitConfigAnalysis/) | Detect | System Init Configuration |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-CF Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/) | Isolate | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-CM Content Modification](https://d3fend.mitre.org/technique/d3f:ContentModification/) | Isolate | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-CQ Content Quarantine](https://d3fend.mitre.org/technique/d3f:ContentQuarantine/) | Isolate | File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-EAL Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) | Isolate | Executable File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-EDL Executable Denylisting](https://d3fend.mitre.org/technique/d3f:ExecutableDenylisting/) | Isolate | Executable File |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [D3-LFP Local File Permissions](https://d3fend.mitre.org/technique/d3f:LocalFilePermissions/) | Isolate | File |

## Recommandations

- Surveiller les modifications des clés de registre de démarrage (Run Keys) en utilisant des outils de surveillance de l'intégrité (D3-FIM) ou des systèmes de détection de configuration système (D3-SICA).
- Appliquer des restrictions de permissions locales (D3-LFP) sur les clés de registre critiques, telles que HKCU\Software\Microsoft\Windows\CurrentVersion\Run, pour limiter les utilisateurs ou processus capables d'y écrire.
- Mettre en place des règles de détection (Sysmon/EDR) pour alerter sur l'exécution de scripts PowerShell (powershell.exe) lancés à partir de chemins de registre de démarrage (T1547.001).
- Effectuer une analyse de l'intégrité des fichiers système et des clés de registre (D3-FIM) pour détecter toute modification non autorisée des chemins de démarrage.

## Incertitudes

- L'attribution de l'activité réseau (domaine 'test.malsight.lab') est une observation de domaine et ne confirme pas une résolution DNS réussie ou une connexion établie. Il s'agit donc d'une tentative de communication.
- Aucune API spécifique n'a été observée, ce qui limite la compréhension des mécanismes d'exécution précis du script PowerShell.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1584.002 (technique d'avant la compromission, non observable dans le labo)
