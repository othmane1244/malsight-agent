# Rapport d'analyse : T01_persistance_run.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` |
| MD5 | `a28653ca8cf8274a353b629a62c4d1b6` |
| Type | unknown |
| Taille | 2146 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, a été observé effectuant trois actions principales : l'établissement d'une persistance système via une clé de registre de démarrage utilisateur, la création ou la modification d'un fichier local, et l'interaction avec un domaine spécifique. Toutes ces actions sont attribuées au processus `powershell.exe` lancé par l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement d'une persistance système via une clé de registre de démarrage utilisateur. | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | observé |
| Création ou écriture d'un fichier de données dans le répertoire local. | `C:\travail\malsight_test.txt` | observé |
| Tentative d'interaction avec un domaine externe. | `test.malsight.lab` | observé |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest |
| [T1592](https://attack.mitre.org/techniques/T1592/) | Gather Victim Host Information | reconnaissance | low | test.malsight.lab |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage (Run keys) pour détecter l'ajout de chemins d'exécution non standard. (Aucun identifiant D3FEND spécifique)
- Mettre en place une surveillance DNS pour détecter les tentatives de résolution de domaines connus ou suspects (ex: test.malsight.lab). (Aucun identifiant D3FEND spécifique)
- Surveiller les opérations de création ou de modification de fichiers dans des répertoires utilisateur non standard (ex: C:\travail). (Aucun identifiant D3FEND spécifique)
- Analyser les hachages (SHA256, MD5) des fichiers exécutables pour les comparer à des bases de données de menaces connues.

## Incertitudes

- Nom ATT&CK corrigé pour T1592 : « Gather Victim Identity » -> « Gather Victim Host Information » (base officielle)
