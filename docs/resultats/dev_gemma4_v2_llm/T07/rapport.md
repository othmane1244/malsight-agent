# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T07_decouverte_systeme.ps1`) qui exécute des utilitaires système Windows standards pour collecter des informations sur l'environnement cible. Les actions observées se concentrent sur la découverte du système (informations système et nom d'hôte) et l'écriture d'un fichier local. Aucune activité réseau ou de modification de registre n'a été observée.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations détaillées sur le système d'exploitation et l'hôte. | `Exécution de l'utilitaire "C:\Windows\system32\systeminfo.exe" et de l'utilitaire "C:\Windows\system32\HOSTNAME.EXE" par le processus powershell.exe (3320).` | observé |
| Création d'un fichier local dans le répertoire 'travail'. | `Création du fichier C:\travail\malsight_t07.txt par le processus powershell.exe (3320).` | observé |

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

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | L'exécution de l'utilitaire "C:\Windows\system32\systeminfo.exe" est une preuve directe de la tentative de collecte d'informations système. |
| [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery | discovery | medium | L'exécution de l'utilitaire "C:\Windows\system32\HOSTNAME.EXE" est une preuve de la tentative de découverte du nom d'hôte du système. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance des chemins de fichiers spécifiques (File Integrity Monitoring) pour détecter l'existence ou la modification du fichier `C:\travail\malsight_t07.txt`.
- Mettre à jour les systèmes de détection d'endpoints (EDR) et les listes de signatures de menaces (Threat Intelligence) avec les hachages suivants : SHA256 : `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` et MD5 : `83410fbb1e5852e13f895ac481f70758`.
- Surveiller l'activité de création ou d'exécution de fichiers dans le répertoire `C:\travail\` pour détecter des comportements anormaux liés à ce chemin d'IOC.

## Incertitudes

- Le contenu exact du script PowerShell n'est pas visible, ce qui rend impossible de déterminer l'intégralité des capacités de l'échantillon.
- Bien qu'un fichier ait été créé (C:\travail\malsight_t07.txt), son contenu, son rôle ou son utilisation ultérieure ne sont pas déterminés par les données fournies.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1592.001 (technique d'avant la compromission, non observable dans le labo)
