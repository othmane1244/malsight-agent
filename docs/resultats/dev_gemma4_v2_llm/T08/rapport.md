# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, exécute plusieurs utilitaires système standards de Windows pour effectuer une découverte réseau (network discovery). Il interagit de manière significative avec le registre Windows, en écrivant et en accédant à des clés spécifiques liées à un agent système. Enfin, il écrit un fichier texte dans le répertoire de travail. L'ensemble des activités suggère une phase de reconnaissance et de préparation de persistance.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils de découverte réseau pour la collecte d'informations système. | `L'échantillon exécute séquentiellement les utilitaires suivants via powershell.exe : "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a.` | observé |
| Modification et accès à des clés de registre liées à un agent système. | `L'activité de modification de registre est attribuée à ARP.EXE (8168) et cible les chemins suivants : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs.` | observé |
| Écriture d'un fichier dans le répertoire de travail. | `Le fichier "C:\travail\malsight_t08.txt" est créé par powershell.exe (7472).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` | fichier |
| md5 | `2006d0747f6ab9022f05118743b17516` | fichier |
| file_path | `C:\travail\malsight_t08.txt` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs` | extraction |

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
| [T1016](https://attack.mitre.org/techniques/T1016/) | System Network Configuration Discovery | discovery | medium | L'exécution de "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a indique une recherche active d'informations de configuration réseau. |
| [T1574.011](https://attack.mitre.org/techniques/T1574/011/) | Services Registry Permissions Weakness | stealth, execution | medium | L'accès et la modification des clés de registre HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs et HKLM\SOFTWARE\Microsoft\RFC1156Agent indiquent une tentative de manipulation des paramètres de service. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance des hachages (SHA256 et MD5) pour détecter l'exécution de l'échantillon. (Détection)
- Surveiller les écritures dans les clés de registre spécifiques, notamment `HKLM\SOFTWARE\Microsoft\RFC1156Agent`, pour détecter toute modification ou création non autorisée. (Détection)
- Implémenter des règles de détection de fichiers basées sur le chemin `C:\travail\malsight_t08.txt` pour identifier la présence de ce fichier. (Détection)
- Effectuer un durcissement des droits d'écriture sur les clés de registre système critiques pour empêcher l'installation de composants non sollicités sous `HKLM\SOFTWARE\Microsoft\`.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1543.001 (aucune valeur reconnaissable)
