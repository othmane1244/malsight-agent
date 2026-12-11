# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé `T07_decouverte_systeme.ps1`, exécute des outils système standards pour collecter des informations sur l'environnement cible. Les activités observées se limitent à la découverte d'informations système (OS, nom d'hôte) et à la création d'un fichier local. Aucune activité réseau malveillante ou de persistance n'a été observée. L'ensemble des actions est orienté vers la phase de reconnaissance.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système et d'identification de l'hôte. | `L'exécution de "C:\Windows\system32\systeminfo.exe" et "C:\Windows\system32\HOSTNAME.EXE" par powershell.exe (3320).` | observé |
| Création d'un fichier local dans le répertoire de travail. | `powershell.exe (3320) crée le fichier C:\travail\malsight_t07.txt.` | observé |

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

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | L'exécution de "C:\Windows\system32\systeminfo.exe" et "C:\Windows\system32\HOSTNAME.EXE" par powershell.exe (3320) indique une tentative de collecte d'informations détaillées sur le système d'exploitation et l'architecture de l'hôte. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance des hachages (SHA256 et MD5) pour détecter toute réapparition des valeurs suivantes : 91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7 et 83410fbb1e5852e13f895ac481f70758. (Détection : YARA/Sigma)
- Surveiller l'activité de création de fichiers dans le répertoire C:\travail\, en particulier les fichiers portant l'extension.txt, pour détecter des écritures inhabituelles. (Détection : Sysmon)
- Durcir les politiques de sécurité pour limiter les droits d'écriture dans les répertoires utilisateur par défaut (comme C:\travail\) aux processus légitimes uniquement. (Durcissement : GPO/ACL)
- Mettre en place une surveillance des chemins de fichiers spécifiques (file path monitoring) pour détecter l'accès ou la modification de C:\travail\malsight_t07.txt. (Détection : Sysmon)

## Incertitudes

- Le contenu et la finalité du fichier créé, C:\travail\malsight_t07.txt, ne sont pas déterminés par les données fournies.
