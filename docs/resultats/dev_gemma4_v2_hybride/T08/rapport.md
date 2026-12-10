# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, exécute plusieurs outils système pour effectuer une découverte d'informations réseau (Network Discovery). Il modifie également plusieurs clés de registre sous la racine `HKLM\SOFTWARE\Microsoft\RFC1156Agent` et écrit un fichier local nommé `C:\travail\malsight_t08.txt`. L'ensemble des actions est orienté vers la collecte d'informations sur le système et son environnement réseau.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte d'informations réseau (Network Discovery) | `L'exécution de "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a, toutes attribuées à powershell.exe (7472).` | observé |
| Modification de clés de registre spécifiques | `L'écriture de clés de registre par ARP.EXE (8168) : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs.` | observé |
| Écriture d'un fichier local | `Création du fichier "C:\travail\malsight_t08.txt" par powershell.exe (7472).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` | fichier |
| md5 | `2006d0747f6ab9022f05118743b17516` | fichier |
| file_path | `C:\travail\malsight_t08.txt` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1016](https://attack.mitre.org/techniques/T1016/) | System Network Configuration Discovery | discovery | rule | high | règle R-T1016-processus : "C:\Windows\system32\ipconfig.exe" /all (powershell.exe (7472)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1119](https://attack.mitre.org/techniques/T1119/) | Automated Collection | collection | medium | L'utilisation combinée de plusieurs outils système (ipconfig.exe, route.exe, arp.exe) pour collecter des informations sur l'état du système et du réseau. |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-FE File Encryption](https://d3fend.mitre.org/technique/d3f:FileEncryption/) | Harden | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-DA Dynamic Analysis](https://d3fend.mitre.org/technique/d3f:DynamicAnalysis/) | Detect | Executable File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-EFA Emulated File Analysis](https://d3fend.mitre.org/technique/d3f:EmulatedFileAnalysis/) | Detect | Executable File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-FA File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) | Detect | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-FIM File Integrity Monitoring](https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/) | Detect | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-PSA Process Spawn Analysis](https://d3fend.mitre.org/technique/d3f:ProcessSpawnAnalysis/) | Detect | Create Process |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-SCA System Call Analysis](https://d3fend.mitre.org/technique/d3f:SystemCallAnalysis/) | Detect | System Call |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-CF Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/) | Isolate | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-CM Content Modification](https://d3fend.mitre.org/technique/d3f:ContentModification/) | Isolate | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-CQ Content Quarantine](https://d3fend.mitre.org/technique/d3f:ContentQuarantine/) | Isolate | File |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-EAL Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) | Isolate | Create Process |
| [T1016](https://attack.mitre.org/techniques/T1016/) | [D3-EDL Executable Denylisting](https://d3fend.mitre.org/technique/d3f:ExecutableDenylisting/) | Isolate | Executable File |

## Recommandations

- Surveiller l'exécution de l'outil `ipconfig.exe` lorsqu'il est appelé par des processus non standard (comme `powershell.exe`) pour détecter les tentatives de découverte de configuration réseau. (D3-PSA)
- Mettre en place une surveillance de l'intégrité des fichiers (FIM) sur les clés de registre critiques, en particulier celles modifiées ou consultées dans les chemins `HKLM\SOFTWARE\Microsoft\RFC1156Agent\*`, pour détecter les tentatives de persistance. (D3-FIM)
- Utiliser des signatures basées sur les hachages (SHA256 : a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90) pour détecter l'échantillon connu. (D3-DA)
- Durcir les politiques d'exécution pour limiter l'utilisation des outils système de ligne de commande (comme `ipconfig.exe`) aux processus légitimes et attendus. (D3-EAL)

## Incertitudes

- Nom ATT&CK corrigé pour T1119 : « System Information Discovery » -> « Automated Collection » (base officielle)
