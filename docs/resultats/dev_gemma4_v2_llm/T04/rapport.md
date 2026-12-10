# Rapport d'analyse : T04_script_logon.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` |
| MD5 | `79df13f3d86a8156fb0bc208fd4c1536` |
| Type | unknown |
| Taille | 998 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, nommé T04_script_logon.ps1, est un script PowerShell qui exécute des modifications de registre visant à établir la persistance du système. Il modifie une variable d'environnement utilisateur pour pointer vers un script de connexion et modifie également une clé de cache de tâches système. Ces actions suggèrent une tentative d'exécution automatique de code au démarrage ou à la connexion de l'utilisateur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de la persistance via une variable d'environnement de script de connexion utilisateur. | `Le script modifie la clé de registre `HKCU\Environment\UserInitMprLogonScript`.` | observé |
| Modification d'une clé de cache de tâches système. | `Le registre est écrit à l'emplacement `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` | fichier |
| md5 | `79df13f3d86a8156fb0bc208fd4c1536` | fichier |
| registry_key | `HKCU\Environment\UserInitMprLogonScript` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |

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
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Logon Script (Windows) | persistence, privilege-escalation | medium | Modification de la variable d'environnement utilisateur `HKCU\Environment\UserInitMprLogonScript`. |
| [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Network Logon Script | persistence, privilege-escalation | medium | Modification de la variable d'environnement utilisateur `HKCU\Environment\UserInitMprLogonScript`. |
| [T1037](https://attack.mitre.org/techniques/T1037/) | Boot or Logon Initialization Scripts | persistence, privilege-escalation | medium | Modification de la variable d'environnement utilisateur `HKCU\Environment\UserInitMprLogonScript`. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des variables d'environnement de connexion utilisateur (UserInitMprLogonScript) pour détecter les tentatives de persistance au démarrage.
- Surveiller les accès et modifications des clés de registre liées au planificateur de tâches (TaskCache) pour détecter l'installation de tâches cachées ou malveillantes.
- Mettre en place des politiques de contrôle de l'intégrité du code (Code Integrity) pour limiter l'exécution de binaires non signés ou non autorisés.
- Utiliser des règles de détection basées sur les hachages (SHA256: 75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b) pour bloquer l'exécution de l'échantillon.

## Incertitudes

- L'observation de la modification de la clé de cache de tâches système (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo`) est attribuée à `service_window` (svchost.exe), ce qui signifie que l'activité pourrait être une fonction normale du système ou une action déclenchée par un autre processus, et non directement par l'exécution du script PowerShell.
