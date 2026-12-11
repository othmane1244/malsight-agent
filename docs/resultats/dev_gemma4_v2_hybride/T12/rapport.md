# Rapport d'analyse : T12_scenario_combine.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` |
| MD5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` |
| Type | unknown |
| Taille | 1904 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell qui exécute plusieurs actions typiques de la phase de reconnaissance et de persistance. Il commence par collecter des informations système détaillées, puis établit une persistance en écrivant une clé de registre de démarrage. Il dépose également un fichier local et tente de communiquer avec un domaine externe, suggérant une tentative de communication de commande et de contrôle (C2).

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (System Information Discovery) | `kind: "process", value: "C:\Windows\system32\systeminfo.exe", attribution: "sample_tree", process: "powershell.exe (7444)"` | observé |
| Établissement de la persistance via une clé de registre de démarrage | `kind: "registry", value: "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12", attribution: "sample_tree", process: "powershell.exe (7444)"` | observé |
| Dépose un fichier local sur le système | `kind: "file", value: "C:\travail\malsight_t12_info.txt", attribution: "sample_tree", process: "powershell.exe (7444)"` | observé |
| Tentative de communication réseau externe | `kind: "domain", value: "c2.malsight.lab", attribution: "sample_tree", process: "powershell.exe (7444)"` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` | fichier |
| md5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` | fichier |
| domain | `c2.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_t12_info.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `systeminfo.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\systeminfo.exe" |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $CleRun -Name $NomRun -Value $cible -PropertyType String -Force \| Out-Null |
| `Resolve-DnsName` | reseau | static_string | code : $r = Resolve-DnsName -Name $Domaine -DnsOnly -ErrorAction Stop |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | rule | high | règle R-T1082-processus : "C:\Windows\system32\systeminfo.exe" (powershell.exe (7444)) |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | rule | high | règle R-T1547.001-registre : HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12 (powershell.exe (7444)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | kind: "file", value: "C:\travail\malsight_t12_info.txt", attribution: "sample_tree", process: "powershell.exe (7444)" |
| [T1071](https://attack.mitre.org/techniques/T1071/) | Application Layer Protocol | command-and-control | medium | kind: "domain", value: "c2.malsight.lab", attribution: "sample_tree", process: "powershell.exe (7444)" |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-PSA Process Spawn Analysis](https://d3fend.mitre.org/technique/d3f:ProcessSpawnAnalysis/) | Detect | Create Process |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-SCA System Call Analysis](https://d3fend.mitre.org/technique/d3f:SystemCallAnalysis/) | Detect | System Call |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-EAL Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) | Isolate | Create Process |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-EDL Executable Denylisting](https://d3fend.mitre.org/technique/d3f:ExecutableDenylisting/) | Isolate | Create Process |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-HBPI Hardware-based Process Isolation](https://d3fend.mitre.org/technique/d3f:Hardware-basedProcessIsolation/) | Isolate | Create Process |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-SCF System Call Filtering](https://d3fend.mitre.org/technique/d3f:SystemCallFiltering/) | Isolate | System Call |
| [T1082](https://attack.mitre.org/techniques/T1082/) | [D3-DE Decoy Environment](https://d3fend.mitre.org/technique/d3f:DecoyEnvironment/) | Deceive | Decoy Artifact |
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

- Pour détecter la collecte d'informations système (T1082), surveiller l'exécution de commandes système comme 'systeminfo.exe' via des processus intermédiaires (ex: powershell.exe). (D3-PSA)
- Pour prévenir l'établissement de persistance via les clés de registre de démarrage (T1547.001), appliquer des contrôles de permissions stricts sur les chemins de registre critiques comme HKCU\Software\Microsoft\Windows\CurrentVersion\Run. (D3-LFP)
- Mettre en place une surveillance de l'intégrité des fichiers système et des clés de registre critiques pour détecter toute modification non autorisée, notamment sur les chemins de démarrage. (D3-FIM)
- Pour renforcer la sécurité des processus, utiliser des mécanismes de filtrage au niveau des appels système pour bloquer les séquences d'API typiques de reconnaissance d'informations. (D3-SCF)
- Surveiller les tentatives d'écriture de fichiers ou de modifications de registre en utilisant des outils de surveillance de fichiers et de registre pour détecter les IOCs spécifiques (ex: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12). (D3-FIM)
- Analyser les hachages et les chemins de fichiers suspects (ex: 561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586, C:\travail\malsight_t12_info.txt) pour bloquer leur exécution ou leur utilisation. (D3-FA)

## Incertitudes

- Aucune signalée.
