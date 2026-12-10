# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T07_decouverte_systeme.ps1`), exécute des outils système standards pour collecter des informations sur l'hôte et crée ensuite un fichier texte dans le répertoire `C:\travail`. L'activité observée est limitée à la découverte d'informations système et à l'écriture de fichiers, sans aucune activité réseau ou modification de registre détectée.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système de l'hôte | `Exécution de "C:\Windows\system32\HOSTNAME.EXE" et "C:\Windows\system32\systeminfo.exe" par powershell.exe (3320).` | observé |
| Création d'un fichier de données | `Création du fichier "C:\travail\malsight_t07.txt" par powershell.exe (3320).` | observé |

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
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | Exécution de "C:\Windows\system32\HOSTNAME.EXE" et "C:\Windows\system32\systeminfo.exe" pour la découverte d'informations système. |
| [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | File Deletion | stealth | medium | Création du fichier "C:\travail\malsight_t07.txt". |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) pour identifier l'échantillon lors de son exécution ou de sa présence sur le système. (Détection)
- Surveiller de manière proactive le répertoire `C:\travail\` pour détecter la création ou la modification de fichiers non sollicités, en particulier les fichiers texte ou les exécutables qui y sont déposés. (Détection)
- Durcir les permissions sur les répertoires utilisateur par défaut (comme `C:\travail\`) pour limiter la capacité des processus non autorisés à y écrire des fichiers. (Durcissement)
- Intégrer les hachages SHA256 et MD5 fournis dans les systèmes de détection d'intrusion (IDS/EDR) pour bloquer ou alerter sur la présence de ces fichiers spécifiques. (Détection)

## Incertitudes

- Aucune signalée.
