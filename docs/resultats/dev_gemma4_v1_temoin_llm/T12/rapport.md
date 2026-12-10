# Rapport d'analyse : T12_scenario_combine.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` |
| MD5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` |
| Type | unknown |
| Taille | 1904 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T12_scenario_combine.ps1`), exécute plusieurs actions typiques de reconnaissance et de persistance. Il commence par collecter des informations système en exécutant `systeminfo.exe`. Il établit ensuite une persistance en écrivant une clé de registre dans `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. Enfin, il crée un fichier local et tente d'établir une communication réseau avec le domaine `c2.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (Reconnaissance) | `Exécution de l'outil système : "C:\Windows\system32\systeminfo.exe"` | observé |
| Établissement de persistance au niveau du registre | `Création de la clé de registre : HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12` | observé |
| Création d'un fichier local | `Création du fichier : C:\travail\malsight_t12_info.txt` | observé |
| Tentative de communication réseau externe | `Observation du domaine : c2.malsight.lab` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` | fichier |
| md5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` | fichier |
| domain | `c2.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_t12_info.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12` | extraction |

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
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | Exécution de "C:\Windows\system32\systeminfo.exe" pour la collecte d'informations système. |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | Écriture de la clé de registre HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12 pour la persistance. |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | low | Observation du domaine c2.malsight.lab, suggérant une communication via un protocole applicatif. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage utilisateur (Run keys) pour détecter l'ajout de chemins non autorisés. (Détection)
- Mettre en place une surveillance réseau pour détecter les tentatives de résolution DNS ou les connexions sortantes vers des domaines de type C2 connus ou suspects. (Détection)
- Surveiller la création de fichiers dans des répertoires utilisateurs (ex: C:\travail) et analyser leur contenu ou leur extension pour détecter des fuites d'informations. (Détection)
- Effectuer une analyse de hachage des fichiers suspects (SHA256: 561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586, MD5: acbdc6e0398ec6b1e8d774cd8e32b8bf) pour maintenir une base de données de menaces à jour. (Remédiation)

## Incertitudes

- Aucune signalée.
