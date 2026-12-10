# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell qui exécute une série d'outils système Windows pour effectuer une découverte réseau approfondie. Il modifie également des clés de registre spécifiques sous `HKLM\SOFTWARE\Microsoft\RFC1156Agent`, suggérant une tentative de persistance ou de configuration. Enfin, il écrit un fichier texte dans le répertoire `C:\travail`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte d'informations réseau (Network Discovery) | `L'échantillon exécute successivement les commandes suivantes via powershell.exe (7472) : "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a.` | observé |
| Modification du registre pour la configuration système ou la persistance | `L'échantillon interagit avec les clés de registre suivantes, en particulier en écrivant des valeurs sous : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs. Ces modifications sont attribuées à ARP.EXE (8168).` | observé |
| Création d'un fichier sur le système de fichiers | `Un fichier est créé à l'emplacement : C:\travail\malsight_t08.txt, attribué à powershell.exe (7472).` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | L'écriture de clés de registre spécifiques (HKLM\SOFTWARE\Microsoft\RFC1156Agent...) indique une modification intentionnelle du registre. |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | low | La création d'un fichier texte (C:\travail\malsight_t08.txt) peut être associée à la préparation de données ou à un dépôt de charge utile. |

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

- Pour détecter l'utilisation d'outils système comme `ipconfig.exe` avec des arguments spécifiques pour la découverte de configuration réseau (T1016), il est recommandé de mettre en place une surveillance des processus enfants (D3-PSA). Surveiller l'exécution de `ipconfig.exe` lancé par des processus comme `powershell.exe` est une détection clé.
- Pour contrer les tentatives de persistance via les clés de registre observées (HKLM\SOFTWARE\Microsoft\RFC1156Agent...), il est crucial d'appliquer un File Integrity Monitoring (D3-FIM) sur les chemins de registre critiques pour détecter toute écriture non autorisée ou modification de valeurs.
- Afin de limiter l'impact des fichiers potentiellement malveillants ou de l'installation d'agents, le durcissement via l'Executable Allowlisting (D3-EAL) est recommandé pour s'assurer que seuls les exécutables connus et nécessaires peuvent s'exécuter sur le système.
- Une surveillance générale des fichiers (D3-FA) doit être mise en place pour détecter la création ou la modification de fichiers dans des chemins inhabituels, comme le chemin `C:\travail\malsight_t08.txt`.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059.001 (aucune valeur reconnaissable)
