# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, exécuté via PowerShell, effectue des actions de découverte de système et d'information sur l'hôte. Il exécute des utilitaires système standards (`systeminfo.exe` et `HOSTNAME.EXE`) pour collecter des métadonnées sur l'environnement. Enfin, il crée un fichier local dans le répertoire `C:\travail\`. Aucune activité réseau ou appel d'API sensible n'a été observé durant l'analyse.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations sur l'hôte et le système d'exploitation (Discovery) | `Exécution de "C:\Windows\system32\HOSTNAME.EXE" et "C:\Windows\system32\systeminfo.exe" par powershell.exe (3320).` | observé |
| Création de fichiers locaux | `Création du fichier "C:\travail\malsight_t07.txt" par powershell.exe (3320).` | observé |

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
| [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery | discovery | medium | L'exécution de "C:\Windows\system32\HOSTNAME.EXE" est une tentative de découvrir des informations sur l'hôte, ce qui est lié à la découverte de systèmes distants. |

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

- Pour détecter les tentatives de collecte d'informations système (T1082), il est recommandé de mettre en place une surveillance des processus enfants pour détecter les chaînes d'exécution inhabituelles (D3-PSA).
- Pour limiter l'accès aux informations système, il est crucial de surveiller et d'analyser les appels système (D3-SCA) effectués par les processus pour identifier les requêtes anormales.
- Le durcissement des systèmes doit inclure l'application d'une liste blanche (allowlisting) des exécutables système connus pour prévenir l'exécution de binaires non autorisés (D3-EAL).
- Pour une isolation renforcée, il est recommandé de filtrer les appels système (D3-SCF) pour restreindre les fonctionnalités d'information système accessibles aux processus non essentiels.

## Incertitudes

- L'absence d'appels d'API ou d'activité réseau observée ne permet pas de déterminer si l'échantillon a des capacités de communication ou d'interaction avec le système d'exploitation au-delà des processus de découverte.
- Le contenu et l'objectif du fichier créé ("C:\travail\malsight_t07.txt") ne sont pas connus, ce qui rend impossible de déterminer si ce fichier est un artefact de travail ou un indicateur de compromission.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1592.001 (technique d'avant la compromission, non observable dans le labo)
