# Rapport d'analyse : T12_scenario_combine.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` |
| MD5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` |
| Type | unknown |
| Taille | 1904 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T12_scenario_combine.ps1`), exécute plusieurs actions typiques de la phase de reconnaissance et de persistance. Il collecte des informations système en exécutant `systeminfo.exe`, établit une persistance en modifiant une clé de registre de démarrage utilisateur, écrit un fichier local, et tente de communiquer avec un domaine externe. Toutes les communications réseau observées sont considérées comme des tentatives, car aucune connexion établie n'est prouvée.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (Reconnaissance) | `Exécution de l'outil système : "C:\Windows\system32\systeminfo.exe"` | observé |
| Établissement de la persistance via le registre de démarrage | `Modification de la clé de registre : HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12` | observé |
| Écriture de données locales | `Création/écriture de fichier : C:\travail\malsight_t12_info.txt` | observé |
| Tentative de communication réseau C2 | `Tentative de résolution DNS pour le domaine : c2.malsight.lab` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` | fichier |
| md5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` | fichier |
| domain | `c2.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_t12_info.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `systeminfo.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\systeminfo.exe" |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $CleRun -Name $NomRun -Value $cible -PropertyType String -Force \| Out-Null |
| `Resolve-DnsName` | reseau | static_string | code : $r = Resolve-DnsName -Name $Domaine -DnsOnly -ErrorAction Stop |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | Exécution de l'outil système : "C:\Windows\system32\systeminfo.exe" |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | Modification de la clé de registre : HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12 |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | medium | Tentative de résolution DNS pour le domaine : c2.malsight.lab |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'écriture de clés de registre dans les chemins de démarrage utilisateur (ex: HKCU\Software\Microsoft\Windows\CurrentVersion\Run) pour détecter les tentatives de persistance non autorisées.
- Mettre en place une surveillance DNS pour détecter les requêtes vers des domaines connus de Command and Control (C2), tels que c2.malsight.lab.
- Bloquer au niveau du pare-feu toute communication sortante vers des domaines ou adresses IP non répertoriés ou non nécessaires au fonctionnement normal du réseau.
- Effectuer des analyses de hachage (SHA256, MD5) des fichiers suspects et les comparer avec des bases de données de menaces connues.

## Incertitudes

- Le rôle exact du script PowerShell après la collecte d'informations et l'écriture du fichier est inconnu.
- La nature de la valeur associée à la clé de registre HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12 n'est pas précisée, mais elle est utilisée pour établir la persistance.
