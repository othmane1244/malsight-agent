# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T08_decouverte_reseau.ps1`) qui exécute plusieurs outils système standards pour effectuer une reconnaissance réseau. Il modifie également plusieurs clés de registre sous `HKLM\SOFTWARE\Microsoft\RFC1156Agent` et écrit un fichier local. L'ensemble des actions suggère une phase de collecte d'informations et de persistance.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte de configuration réseau (Reconnaissance) | `L'échantillon exécute successivement les outils suivants via `powershell.exe` : "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a.` | observé |
| Modification de clés de registre pour la persistance ou la configuration | `L'échantillon modifie plusieurs clés de registre sous la racine `HKLM\SOFTWARE\Microsoft\RFC1156Agent` : HKLM\SOFTWARE\Microsoft\RFC1156Agent, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion, HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters, et HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs.` | observé |
| Écriture d'un fichier local | `Un fichier est créé à l'emplacement : C:\travail\malsight_t08.txt.` | observé |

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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `ipconfig.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ipconfig.exe" /all |
| `route.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ROUTE.EXE" print |
| `arp.exe` | decouverte | dynamic_process | processus : "C:\Windows\system32\ARP.EXE" -a |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1016](https://attack.mitre.org/techniques/T1016/) | System Network Configuration Discovery | discovery | medium | L'exécution des outils "C:\Windows\system32\ipconfig.exe" /all, "C:\Windows\system32\ROUTE.EXE" print, et "C:\Windows\system32\ARP.EXE" -a indique une recherche d'informations sur la configuration réseau du système. |
| [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | ARP Cache Poisoning | credential-access, collection | medium | L'utilisation de l'outil "C:\Windows\system32\ARP.EXE" -a et la modification des clés de registre sous HKLM\SOFTWARE\Microsoft\RFC1156Agent sont associées à des techniques de manipulation de la couche réseau. |
| [T1543](https://attack.mitre.org/techniques/T1543/) | Create or Modify System Process | persistence, privilege-escalation | medium | La modification de clés de registre spécifiques (ex: HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs) est utilisée pour établir un mécanisme de persistance ou de lancement de processus système. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller la création ou la modification du fichier 'C:\travail\malsight_t08.txt' pour détecter toute activité suspecte.
- Mettre en place des règles de détection (YARA/Sigma) pour identifier les clés de registre spécifiques : 'HKLM\SOFTWARE\Microsoft\RFC1156Agent', 'HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion', 'HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters', et 'HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs'.
- Intégrer les hachages SHA256 (a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90) et MD5 (2006d0747f6ab9022f05118743b17516) dans les systèmes de détection d'intrusion (IDS/EDR) pour bloquer l'exécution de ces artefacts.
- Effectuer un durcissement des politiques de registre pour limiter l'écriture dans les chemins 'HKLM\SOFTWARE\Microsoft\RFC1156Agent' pour les processus non autorisés.

## Incertitudes

- Aucune signalée.
