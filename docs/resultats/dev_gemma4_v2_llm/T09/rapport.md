# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T09_archivage.ps1`) qui exécute une série d'actions de préparation de données (staging). Il crée un répertoire dédié, y dépose plusieurs fichiers de type document, puis archive l'ensemble de ces fichiers dans un fichier ZIP. Ces comportements sont typiques de la collecte de données (data staging) en vue d'une exfiltration potentielle.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de travail pour le staging des données. | `kind: "file", value: "C:\travail\collecte", attribution: "sample_tree", process: "powershell.exe (7900)"` | observé |
| Collecte et dépôt de plusieurs fichiers dans le répertoire de travail. | `kind: "file", value: "C:\travail\collecte\document1.txt", attribution: "sample_tree", process: "powershell.exe (7900)" ; kind: "file", value: "C:\travail\collecte\document2.txt", attribution: "sample_tree", process: "powershell.exe (7900)" ; kind: "file", value: "C:\travail\collecte\document3.txt", attribution: "sample_tree", process: "powershell.exe (7900)"` | observé |
| Compression et archivage des données collectées. | `kind: "file", value: "C:\travail\collecte.zip", attribution: "sample_tree", process: "powershell.exe (7900)"` | observé |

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
| [T1027.015](https://attack.mitre.org/techniques/T1027/015/) | Compression | stealth | medium | La création du fichier "C:\travail\collecte.zip" démontre l'utilisation de la compression pour regrouper des fichiers. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'activité de création de fichiers et de répertoires dans les chemins utilisateur courants (ex: C:\travail\). Une surveillance des événements de création de fichiers (File Creation Events) est recommandée pour détecter le staging de données.
- Mettre en place des règles de détection pour les processus qui créent des archives compressées (ex:.zip) contenant un grand nombre de fichiers provenant de sources multiples, car cela indique souvent une étape de préparation à l'exfiltration de données.
- Effectuer une chasse aux menaces (Threat Hunting) en utilisant les hachages et les chemins d'accès identifiés (sha256: 14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd, md5: 6024d633dd165c894da09e563f5f7da5) pour vérifier si ces artefacts existent encore sur le système et s'ils sont associés à des processus actifs ou des services.
- Durcir les politiques de sécurité pour limiter les droits d'écriture et de modification des répertoires de travail des utilisateurs, en particulier ceux qui sont utilisés pour la collecte de données.

## Incertitudes

- L'intention finale de l'échantillon (exfiltration, chiffrement, etc.) n'est pas déterminée par les données fournies.
- Le contenu réel des fichiers "document1.txt", "document2.txt" et "document3.txt" n'est pas analysé.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1560.001 (aucune valeur reconnaissable)
