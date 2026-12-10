# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, exécute plusieurs actions de type reconnaissance et de modification de système. Il exécute des outils système standards pour la découverte réseau (`ipconfig.exe`, `route.exe`, `arp.exe`), modifie des clés de registre spécifiques sous `HKLM\SOFTWARE\Microsoft\RFC1156Agent`, et écrit un fichier local sur le système.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte d'informations réseau (Reconnaissance) | `L'échantillon exécute successivement : "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a. Ces actions sont attribuées à powershell.exe (7472).` | observé |
| Modification de clés de registre spécifiques | `L'échantillon interagit avec les clés suivantes, attribuées à ARP.EXE (8168) : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs.` | observé |
| Création d'un fichier local | `Un fichier est créé à l'emplacement : C:\travail\malsight_t08.txt, attribué à powershell.exe (7472).` | observé |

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
| [T1542](https://attack.mitre.org/techniques/T1542/) | Pre-OS Boot | stealth, persistence | medium | Modification de clés de registre sous HKLM\SOFTWARE\Microsoft\RFC1156Agent, suggérant une tentative de persistance ou de configuration système. |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | Création du fichier C:\travail\malsight_t08.txt. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place des règles de détection basées sur les hachages SHA256 et MD5 fournis pour bloquer l'exécution de ces fichiers (Détection par hachage).
- Surveiller et alerter sur toute modification ou création des clés de registre listées, en particulier dans la branche HKLM\SOFTWARE\Microsoft\RFC1156Agent, car elles pourraient indiquer une persistance ou une configuration malveillante (Surveillance de registre).
- Effectuer une analyse de l'intégrité des fichiers système et des clés de registre mentionnées pour s'assurer qu'elles correspondent aux valeurs attendues et qu'aucune modification non autorisée n'a eu lieu (Vérification de l'intégrité).
- Mettre en place une politique de restriction des droits d'écriture sur les chemins de fichiers spécifiques (ex: C:\travail\) pour limiter la capacité d'un attaquant à déposer des fichiers de manière persistante (Durcissement des chemins de fichiers).

## Incertitudes

- Le but exact de la modification des clés de registre sous HKLM\SOFTWARE\Microsoft\RFC1156Agent n'est pas déterminé par les données fournies.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1082
