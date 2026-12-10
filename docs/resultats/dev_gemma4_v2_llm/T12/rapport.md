# Rapport d'analyse : T12_scenario_combine.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586` |
| MD5 | `acbdc6e0398ec6b1e8d774cd8e32b8bf` |
| Type | unknown |
| Taille | 1904 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T12_scenario_combine.ps1`), exécute plusieurs actions typiques de la phase de reconnaissance et de persistance. Il collecte des informations système, établit un mécanisme de persistance au niveau du registre, écrit un fichier local, et tente d'établir une communication avec un domaine externe. Toutes les communications réseau sont considérées comme des tentatives, car aucune connexion établie ou réponse réseau n'a été prouvée.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (System Information Discovery) | `Exécution du processus "C:\Windows\system32\systeminfo.exe" par powershell.exe (7444).` | observé |
| Établissement d'un mécanisme de persistance au démarrage | `Écriture de la clé de registre "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12" par powershell.exe (7444).` | observé |
| Création d'un fichier local | `Création du fichier "C:\travail\malsight_t12_info.txt" par powershell.exe (7444).` | observé |
| Tentative de communication avec un domaine externe (C2) | `Observation du domaine "c2.malsight.lab" par powershell.exe (7444).` | observé |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12 |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | C:\Windows\system32\systeminfo.exe |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | command-and-control | medium | c2.malsight.lab |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage utilisateur (Run keys) pour détecter l'ajout de chemins ou de valeurs inconnues, en particulier dans HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
- Mettre en place une surveillance réseau (DNS/Proxy) pour détecter les requêtes vers des domaines non répertoriés ou connus pour être des serveurs de commande et de contrôle (C2), comme 'c2.malsight.lab'.
- Surveiller la création de fichiers dans des répertoires utilisateur non standard (ex. C:\travail\) et analyser leur contenu pour détecter des informations sensibles ou des marqueurs de persistance.
- Analyser les hachages (SHA256 et MD5) des fichiers exécutables suspects et les intégrer dans les listes de blocage (Threat Intelligence) pour une détection précoce.

## Incertitudes

- Le rôle exact du fichier "C:\travail\malsight_t12_info.txt" n'est pas déterminé par les données fournies.
- L'activité réseau concernant le domaine "c2.malsight.lab" est une tentative (tentative de résolution DNS ou de connexion) car aucune connexion établie ou réponse réseau réussie n'a été prouvée.
