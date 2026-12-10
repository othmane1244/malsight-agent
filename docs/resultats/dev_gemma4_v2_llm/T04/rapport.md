# Rapport d'analyse : T04_script_logon.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` |
| MD5 | `79df13f3d86a8156fb0bc208fd4c1536` |
| Type | unknown |
| Taille | 998 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé `T04_script_logon.ps1`, a été observé en train d'établir des mécanismes de persistance en modifiant deux emplacements de registre critiques. Premièrement, il écrit une valeur dans la variable d'environnement de connexion utilisateur (`HKCU\Environment\UserInitMprLogonScript`), ce qui est une technique classique pour exécuter des scripts au démarrage de session. Deuxièmement, il modifie le cache des tâches planifiées du système (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo`), suggérant une tentative de persistance via un mécanisme de planification système.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de persistance via la variable d'environnement de script de connexion utilisateur. | `écriture de la clé de registre `HKCU\Environment\UserInitMprLogonScript` par `powershell.exe (8064)`.` | observé |
| Modification du cache des tâches planifiées du système. | `écriture de la clé de registre `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` par `svchost.exe (1448)`.` | observé |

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
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Logon Script (Windows) | persistence, privilege-escalation | medium | Modification de la clé de registre `HKCU\Environment\UserInitMprLogonScript`. |
| [T1037](https://attack.mitre.org/techniques/T1037/) | Boot or Logon Initialization Scripts | persistence, privilege-escalation | medium | Modification de la clé de registre `HKCU\Environment\UserInitMprLogonScript`. |
| [T1485](https://attack.mitre.org/techniques/T1485/) | Data Destruction | impact | medium | Modification de la clé de registre `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo`. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage et de session utilisateur, notamment `HKCU\Environment\UserInitMprLogonScript`, pour détecter toute modification non autorisée (Détection Sysmon Event ID 12/13).
- Surveiller les modifications des clés de registre liées aux tâches planifiées (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\*`) pour détecter l'ajout ou la modification de tâches suspectes.
- Mettre en place des règles de détection basées sur les hachages SHA256 et MD5 fournis pour bloquer l'exécution de ces fichiers spécifiques (Détection EDR/Antivirus).
- Effectuer des analyses comportementales approfondies des processus qui accèdent ou modifient les chemins de registre listés, même si l'activité est considérée comme de fond de Windows.

## Incertitudes

- L'intention exacte de la modification de la clé `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` n'est pas claire ; bien que l'attribution soit `service_window`, le contexte d'utilisation de cette modification par l'échantillon reste une déduction.
- Le script PowerShell n'a pas été observé en train d'exécuter de code ou de communiquer avec des ressources externes, son rôle est limité à la modification de clés de registre.
