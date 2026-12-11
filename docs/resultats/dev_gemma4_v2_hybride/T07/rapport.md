# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T07_decouverte_systeme.ps1`) qui exécute des outils système natifs de Windows pour collecter des informations sur l'environnement cible. Il est également observé qu'il écrit un fichier texte dans le répertoire `C:\travail\`. L'activité principale est donc la découverte d'informations système et la création de fichiers locaux.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système détaillées (System Discovery) | `L'échantillon exécute des utilitaires système natifs via powershell.exe (3320) pour récupérer des métadonnées de l'OS et du système.` | observé |
| Écriture de fichiers locaux (File Staging) | `Le processus powershell.exe (3320) écrit ou crée le fichier `C:\travail\malsight_t07.txt`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` | fichier |
| md5 | `83410fbb1e5852e13f895ac481f70758` | fichier |
| file_path | `C:\travail\malsight_t07.txt` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `hostname.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\HOSTNAME.EXE" |
| `systeminfo.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\systeminfo.exe" |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | rule | high | règle R-T1082-processus : "C:\Windows\system32\HOSTNAME.EXE" (powershell.exe (3320)) |

## Suggestions à valider par l'analyste

- Aucune.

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

- Mettre en place une détection des processus enfants (Process Spawn Analysis) pour surveiller les exécutions de commandes système inhabituelles, en particulier celles utilisant des outils de ligne de commande comme PowerShell (D3-PSA).
- Implémenter une analyse des appels système (System Call Analysis) pour détecter les séquences d'appels typiques de la collecte d'informations système (D3-SCA).
- Durcir l'environnement en appliquant une liste blanche d'exécutables (Executable Allowlisting) pour limiter les outils système pouvant être détournés pour la découverte d'informations (D3-EAL).

## Incertitudes

- Le but exact de l'exécution des utilitaires `HOSTNAME.EXE` et `systeminfo.exe` n'est pas déterminé, mais cela constitue une activité de découverte.
- Le contenu et la finalité du fichier `C:\travail\malsight_t07.txt` ne sont pas connus.
