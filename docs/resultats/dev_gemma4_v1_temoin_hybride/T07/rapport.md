# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`.ps1`) qui exécute des utilitaires système standards de Windows pour collecter des informations sur l'environnement cible (discovery). Il écrit également un fichier dans le répertoire `C:\travail`. L'activité observée est limitée à la collecte d'informations et à l'écriture de fichiers, sans communication réseau établie.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (System Discovery) | `Exécution de "C:\Windows\system32\HOSTNAME.EXE" et "C:\Windows\system32\systeminfo.exe" via powershell.exe (3320).` | observé |
| Écriture d'un fichier local | `Création du fichier "C:\travail\malsight_t07.txt" par powershell.exe (3320).` | observé |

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

- Surveiller les appels système et la création de processus pour détecter les tentatives de collecte d'informations système (T1082). (D3-PSA)
- Mettre en place des règles de détection basées sur les hachages SHA256 (91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7) et MD5 (83410fbb1e5852e13f895ac481f70758) dans les systèmes de sécurité (YARA/Sigma).
- Durcir l'environnement en appliquant des politiques de liste blanche (Allowlisting) pour les exécutables critiques afin de limiter l'exécution de processus non autorisés. (D3-EAL)
- Surveiller les tentatives d'accès aux informations système sensibles (ex: noms d'hôtes, listes de processus) via des outils de monitoring de journalisation (Sysmon, Auditd).

## Incertitudes

- Le contenu exact des informations collectées par l'exécution de systeminfo.exe et HOSTNAME.EXE n'est pas visible dans les données fournies.
- Le but et le contenu du fichier "C:\travail\malsight_t07.txt" ne sont pas déterminés.
