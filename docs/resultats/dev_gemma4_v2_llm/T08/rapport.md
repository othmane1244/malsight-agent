# Rapport d'analyse : T08_decouverte_reseau.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `a8957953c905b4f7c069d1f759816f77a93a0334ca0c8436fd91993676a3cf90` |
| MD5 | `2006d0747f6ab9022f05118743b17516` |
| Type | unknown |
| Taille | 1030 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé `T08_decouverte_reseau.ps1`, exécute une série de commandes système visant la découverte d'informations réseau (network discovery). Il modifie également plusieurs clés de registre spécifiques sous `HKLM\SOFTWARE\Microsoft\RFC1156Agent` et dépose un fichier texte dans le répertoire `C:\travail`. L'activité est caractérisée par l'utilisation d'outils système légitimes (`ipconfig.exe`, `route.exe`, `arp.exe`) pour des objectifs potentiellement malveillants de reconnaissance.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'outils système pour la découverte d'informations réseau (Network Discovery) | `Exécution de "C:\Windows\system32\ipconfig.exe" /all par powershell.exe (7472) ; Exécution de "C:\Windows\system32\ROUTE.EXE" print par powershell.exe (7472) ; Exécution de "C:\Windows\system32\ARP.EXE" -a par powershell.exe (7472).` | observé |
| Modification et écriture de clés de registre liées à l'agent RFC1156 | `Modification des clés suivantes : HKLM\SOFTWARE\Microsoft\RFC1156Agent ; HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion ; HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters ; HKLM\SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion\Parameters\TrapPollTimeMilliSecs. Ces modifications sont attribuées à ARP.EXE (8168).` | observé |
| Création d'un fichier de données | `Écriture du fichier "C:\travail\malsight_t08.txt" par powershell.exe (7472).` | observé |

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
| [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | ARP Cache Poisoning | credential-access, collection | medium | L'utilisation de l'outil ARP.EXE et la modification des clés de registre HKLM\SOFTWARE\Microsoft\RFC1156Agent sont cohérentes avec une activité de manipulation de la table ARP. |
| [T1547.012](https://attack.mitre.org/techniques/T1547/012/) | Print Processors | persistence, privilege-escalation | medium | L'exécution de "C:\Windows\system32\ROUTE.EXE" print et les modifications de registre sont associées à l'abus de processeurs d'impression. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller l'écriture de clés de registre spécifiques, notamment celles associées à l'agent RFC1156, pour détecter toute modification non autorisée ou l'ajout de paramètres inhabituels. (Surveillance générale)
- Mettre en place des règles de détection (YARA/Sigma) basées sur les hachages SHA256 et MD5 fournis pour identifier rapidement toute réapparition de l'échantillon. (Détection)
- Surveiller les chemins de fichiers spécifiques, tels que C:\travail\malsight_t08.txt, pour détecter la création ou la modification de fichiers suspects dans des répertoires non standard. (Détection)
- Effectuer des analyses de comportement basées sur les clés de registre persistantes (HKLM\SOFTWARE\Microsoft\RFC1156Agent) pour vérifier l'intégrité du système et détecter les modifications de configuration de l'agent.

## Incertitudes

- Brouillon LLM partiellement invalide : 1 élément(s) incomplet(s) écarté(s) (attack : {"id": "T1543", "source": "capa", "confidence": "medium"})
