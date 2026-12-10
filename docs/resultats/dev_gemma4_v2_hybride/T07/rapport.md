# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T07_decouverte_systeme.ps1`) qui exécute des outils système natifs pour collecter des informations sur l'environnement cible (découverte de système) et écrit ensuite un fichier texte local. Aucune activité réseau n'a été observée, et toutes les actions sont attribuées à l'exécution du processus `powershell.exe` par l'échantillon lui-même.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système et d'identification de l'hôte (System Discovery) | `Exécution de "C:\Windows\system32\HOSTNAME.EXE" et "C:\Windows\system32\systeminfo.exe" par powershell.exe (3320).` | observé |
| Création d'un fichier local (File Dropping) | `Création du fichier "C:\travail\malsight_t07.txt" par powershell.exe (3320).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` | fichier |
| md5 | `83410fbb1e5852e13f895ac481f70758` | fichier |
| file_path | `C:\travail\malsight_t07.txt` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | rule | high | règle R-T1082-processus : "C:\Windows\system32\HOSTNAME.EXE" (powershell.exe (3320)) |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | Création du fichier "C:\travail\malsight_t07.txt" |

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

## Recommandations

- Pour détecter les tentatives de collecte d'informations système (T1082), il est recommandé de surveiller les événements de création de processus (Process Spawn Analysis) pour identifier les chaînes d'exécution inhabituelles ou l'utilisation de binaires système pour des tâches de reconnaissance. (D3-PSA)
- Mettre en place une analyse des appels système (System Call Analysis) pour détecter les séquences d'API utilisées pour interroger les métadonnées du système d'exploitation (ex: récupération du nom d'hôte, version du système). (D3-SCA)
- Durcir l'environnement en appliquant l'Allowlisting exécutable (Executable Allowlisting) pour garantir que seuls les binaires système et les applications autorisées puissent être exécutés, limitant ainsi l'utilisation de chemins non standard pour la découverte d'informations. (D3-EAL)
- Implémenter un filtrage des appels système (System Call Filtering) pour bloquer les appels spécifiques qui correspondent aux signatures de reconnaissance de système, même si le processus est légitime. (D3-SCF)

## Incertitudes

- Aucune signalée.
