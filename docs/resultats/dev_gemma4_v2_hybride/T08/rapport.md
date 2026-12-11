# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, exécute une série d'actions de découverte système et de modification de registre. Il exécute des outils système standards (`ipconfig.exe`, `route.exe`, `arp.exe`) pour collecter des informations réseau. Par la suite, il écrit plusieurs clés de registre sous `HKLM\SOFTWARE\Microsoft\RFC1156Agent` et dépose un fichier texte local (`C:\travail\malsight_t08.txt`).

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte d'informations réseau (Network Discovery) | `L'échantillon exécute successivement les commandes suivantes via powershell.exe : "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a.` | observé |
| Modification de clés de registre pour configurer un agent système | `L'échantillon écrit plusieurs clés de registre sous la racine HKLM\SOFTWARE\Microsoft\RFC1156Agent, notamment : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs.` | observé |
| Écriture d'un fichier local | `Un fichier est créé à l'emplacement : C:\travail\malsight_t08.txt.` | observé |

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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `ipconfig.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ipconfig.exe" /all |
| `route.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ROUTE.EXE" print |
| `arp.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ARP.EXE" -a |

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
| [T1547](https://attack.mitre.org/techniques/T1547/) | Boot or Logon Autostart Execution | persistence, privilege-escalation | medium | L'écriture de clés de registre multiples sous HKLM\SOFTWARE\Microsoft\RFC1156Agent suggère une tentative de persistance ou de configuration de service système. |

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

- Mettre en place une surveillance des processus enfants (D3-PSA) pour détecter les cas où des outils système comme `ipconfig.exe` sont exécutés par des processus inattendus (ex: `powershell.exe`), afin de détecter les tentatives de découverte réseau (T1016).
- Implémenter un File Integrity Monitoring (D3-FIM) sur les clés de registre critiques, notamment `HKLM\SOFTWARE\Microsoft\RFC1156Agent` et ses sous-clés, pour détecter toute modification non autorisée de la persistance ou des paramètres de configuration.
- Utiliser le Content Filtering (D3-CF) pour bloquer l'exécution ou l'accès aux fichiers basés sur les hachages SHA256 (`a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90`) et MD5 (`2006d0747f6ab9022f05118743b17516`), et pour bloquer l'accès au chemin de fichier `C:\travail\malsight_t08.txt`.

## Incertitudes

- La modification des clés de registre sous HKLM\SOFTWARE\Microsoft\RFC1156Agent n'indique pas de manière certaine une persistance active (T1547), mais elle est cohérente avec une tentative de configuration de service système.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1082
