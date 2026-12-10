# Rapport d'analyse : T01_persistance_run.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` |
| MD5 | `a28653ca8cf8274a353b629a62c4d1b6` |
| Type | unknown |
| Taille | 2146 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T01_persistance_run.ps1`), a été observé exécutant plusieurs actions distinctes : l'établissement d'une persistance système via une clé de registre de démarrage, la création d'un fichier local, et une tentative d'interaction avec un domaine spécifique. Ces actions suggèrent des efforts de persistance et de communication réseau potentiels.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement d'une persistance système via une clé de registre de démarrage. | `Le registre a été modifié pour ajouter une entrée de démarrage : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` (Attribution : sample_tree, Processus : powershell.exe (7552)).` | observé |
| Création d'un fichier local dans le répertoire de travail. | `Un fichier nommé `malsight_test.txt` a été créé à l'emplacement `C:\travail\malsight_test.txt` (Attribution : sample_tree, Processus : powershell.exe (7552)).` | observé |
| Tentative d'interaction avec un domaine externe. | `Une observation de domaine a été enregistrée pour `test.malsight.lab` (Attribution : sample_tree, Processus : powershell.exe (7552)).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` | fichier |
| md5 | `a28653ca8cf8274a353b629a62c4d1b6` | fichier |
| domain | `test.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_test.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | extraction |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | Modification de la clé de registre de démarrage : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest`. |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | command-and-control | medium | Observation de domaine : `test.malsight.lab` (Indique une tentative d'utilisation du protocole DNS pour la communication). |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications de clés de registre spécifiques aux chemins de démarrage utilisateur, notamment la clé `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest`, pour détecter toute tentative de persistance.
- Mettre en place des règles de détection de fichiers basées sur les hachages SHA256 (`fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e`) et MD5 (`a28653ca8cf8274a353b629a62c4d1b6`) pour bloquer l'exécution de l'échantillon.
- Surveiller et bloquer les tentatives de résolution DNS vers le domaine `test.malsight.lab` au niveau du pare-feu ou du système DNS pour prévenir les communications C2.
- Surveiller la création de fichiers dans des chemins non standard ou temporaires, comme `C:\travail\malsight_test.txt`, et vérifier les permissions associées.
- Effectuer des analyses de comportement basées sur les IOCs pour identifier les processus qui accèdent ou modifient les clés de registre de démarrage utilisateur.

## Incertitudes

- L'observation du domaine `test.malsight.lab` est une tentative de résolution ou d'interaction réseau. Étant donné qu'aucune connexion établie ou octet échangé n'est prouvé, cette activité est considérée comme une tentative et non une communication réussie.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-HASH
- ID D3FEND absent du cache retiré d'une recommandation : D3-DNS
- ID D3FEND absent du cache retiré d'une recommandation : D3-FILE
