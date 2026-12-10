# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé T09_archivage.ps1, exécute des opérations de manipulation de fichiers et de répertoire sur le système de fichiers local. Il crée un répertoire de collecte, y écrit plusieurs fichiers texte, puis archive l'ensemble de ces données dans un fichier ZIP. Aucune activité réseau, de registre ou d'API système n'a été observée dans les données fournies.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de collecte de données | `Création du répertoire : C:\travail\collecte` | observé |
| Écriture de plusieurs fichiers de données dans le répertoire de collecte | `Création des fichiers : C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Compression et archivage des données collectées | `Création du fichier compressé : C:\travail\collecte.zip` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` | fichier |
| md5 | `6024d633dd165c894da09e563f5f7da5` | fichier |
| file_path | `C:\travail\collecte` | extraction |
| file_path | `C:\travail\collecte.zip` | extraction |
| file_path | `C:\travail\collecte\` | extraction |
| file_path | `C:\travail\collecte\document1.txt` | extraction |
| file_path | `C:\travail\collecte\document2.txt` | extraction |
| file_path | `C:\travail\collecte\document3.txt` | extraction |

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
| [T1074](https://attack.mitre.org/techniques/T1074/) | Data Staged | collection | medium | L'échantillon crée et remplit un répertoire (C:\travail\collecte) puis archive le contenu dans un fichier ZIP (C:\travail\collecte.zip), ce qui correspond à la phase de staging de données. |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive via Utility | collection | medium | L'échantillon crée un fichier compressé (C:\travail\collecte.zip) à partir de plusieurs fichiers, ce qui est une technique d'archivage via utilitaire. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les hachages connus de l'échantillon (SHA256 et MD5) via des outils de détection de fichiers (YARA, Sigma) pour bloquer l'exécution de l'artefact.
- Mettre en place des règles de détection (Sysmon/EDR) pour surveiller la création de répertoires et de fichiers dans des chemins non standard ou sensibles, tels que C:\travail\collecte.
- Appliquer le principe du moindre privilège (Least Privilege) pour restreindre les droits d'écriture des utilisateurs sur des répertoires de travail génériques (ex: C:\travail), afin de limiter la capacité de l'échantillon à déposer des artefacts.
- Effectuer une analyse de comportement approfondie (sandboxing) de tout exécutable déposant des fichiers multiples et structurés dans un répertoire de travail, afin de déterminer l'objectif de la collecte de données.

## Incertitudes

- Le contexte d'exécution du script (comment il a été lancé) n'est pas précisé, mais l'activité est attribuée au processus powershell.exe (7900).
- L'intention des fichiers créés (document1.txt, document2.txt, document3.txt) est inconnue ; ils sont traités ici comme des données collectées et non comme des données réelles.
