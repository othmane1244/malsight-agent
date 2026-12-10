# Rapport d'analyse : T06_powershell_encode.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` |
| MD5 | `93e6808250a5e84400feff270ba03042` |
| Type | unknown |
| Taille | 1199 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T06_powershell_encode.ps1`) qui exécute une commande encodée via `powershell.exe`. Après cette exécution, il est observé qu'un fichier texte est créé dans le répertoire `C:\travail\`. L'activité principale est l'utilisation d'encodage pour masquer le contenu exécuté, et la création d'un fichier local.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'une commande PowerShell encodée | `powershell.exe (7560) avec l'argument : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA` | observé |
| Création d'un fichier local | `powershell.exe (8252) écrivant dans le fichier : C:\travail\malsight_t06.txt` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` | fichier |
| md5 | `93e6808250a5e84400feff270ba03042` | fichier |
| file_path | `C:\travail\malsight_t06.txt` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | execution | rule | high | règle R-T1059.001-encodee : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA (powershell.exe (7560)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1027](https://attack.mitre.org/techniques/T1027/) | Obfuscated Files or Information | stealth | medium | L'utilisation de l'argument -EncodedCommand dans l'exécution de powershell.exe : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA |
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | execution | medium | L'exécution du processus : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-FE File Encryption](https://d3fend.mitre.org/technique/d3f:FileEncryption/) | Harden | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-DA Dynamic Analysis](https://d3fend.mitre.org/technique/d3f:DynamicAnalysis/) | Detect | Executable File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-EFA Emulated File Analysis](https://d3fend.mitre.org/technique/d3f:EmulatedFileAnalysis/) | Detect | Executable File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-FA File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) | Detect | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-FIM File Integrity Monitoring](https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/) | Detect | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-CF Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/) | Isolate | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-CM Content Modification](https://d3fend.mitre.org/technique/d3f:ContentModification/) | Isolate | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-CQ Content Quarantine](https://d3fend.mitre.org/technique/d3f:ContentQuarantine/) | Isolate | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-EAL Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) | Isolate | Executable File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-EDL Executable Denylisting](https://d3fend.mitre.org/technique/d3f:ExecutableDenylisting/) | Isolate | Executable File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-LFP Local File Permissions](https://d3fend.mitre.org/technique/d3f:LocalFilePermissions/) | Isolate | File |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | [D3-RFAM Remote File Access Mediation](https://d3fend.mitre.org/technique/d3f:RemoteFileAccessMediation/) | Isolate | File |

## Recommandations

- Mettre en place des règles de détection (Sysmon/Sigma) pour surveiller l'exécution de PowerShell utilisant des arguments d'encodage tels que `-EncodedCommand` ou des chaînes de caractères Base64, car cela indique une tentative d'exécution de code obscurci (T1059.001).
- Durcir l'environnement d'exécution en appliquant une liste blanche d'exécutables (Allowlisting) pour limiter l'utilisation de PowerShell aux seuls scripts et chemins strictement nécessaires (D3-EAL).
- Implémenter des politiques de filtrage de contenu (D3-CF) pour inspecter et désinfecter les scripts et les fichiers avant qu'ils ne puissent être exécutés, afin de neutraliser les charges utiles encodées.
- Surveiller et bloquer l'utilisation de PowerShell avec des arguments d'encodage ou des chaînes de caractères longues et non standard, en particulier lorsqu'ils sont exécutés à partir de chemins inhabituels ou de processus non liés à l'utilisateur (T1059.001).
- Utiliser les IOCs identifiés (SHA256: 218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219, MD5: 93e6808250a5e84400feff270ba03042, chemin: C:\travail\malsight_t06.txt) pour créer des règles de détection et de blocage immédiates au niveau EDR/NGFW.

## Incertitudes

- Le contenu exact de
