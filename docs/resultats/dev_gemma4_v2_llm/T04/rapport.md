# Rapport d'analyse : T04_script_logon.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` |
| MD5 | `79df13f3d86a8156fb0bc208fd4c1536` |
| Type | unknown |
| Taille | 998 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé `T04_script_logon.ps1`, a été observé en train d'exécuter des modifications de registre visant à établir des points de persistance. Ces modifications ciblent à la fois les variables d'environnement utilisateur pour les scripts de connexion et le cache des tâches planifiées système. Aucune activité réseau n'a été observée. L'activité est fortement indicative d'une tentative de persistance au niveau du système d'exploitation.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de persistance via la modification des scripts de connexion utilisateur. | `registry write to HKCU\Environment\UserInitMprLogonScript` | observé |
| Modification du cache des tâches planifiées système. | `registry write to HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` | fichier |
| md5 | `79df13f3d86a8156fb0bc208fd4c1536` | fichier |
| registry_key | `HKCU\Environment\UserInitMprLogonScript` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $Cle -Name $Nom -Value $cible -PropertyType String -Force \| Out-Null |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Logon Script (Windows) | persistence, privilege-escalation | medium | HKCU\Environment\UserInitMprLogonScript |
| [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Network Logon Script | persistence, privilege-escalation | medium | HKCU\Environment\UserInitMprLogonScript |
| [T1037](https://attack.mitre.org/techniques/T1037/) | Boot or Logon Initialization Scripts | persistence, privilege-escalation | medium | HKCU\Environment\UserInitMprLogonScript |
| [T1037.002](https://attack.mitre.org/techniques/T1037/002/) | Login Hook | persistence, privilege-escalation | medium | HKCU\Environment\UserInitMprLogonScript |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre associées aux scripts de connexion utilisateur (UserInit) pour détecter toute modification non autorisée. (Détection : Sysmon Event ID 12/13, filtrer sur les chemins de registre : HKCU\Environment\UserInitMprLogonScript)
- Mettre en place des règles de détection (YARA/Sigma) basées sur les hachages SHA256 et MD5 fournis pour identifier l'échantillon dans le système de fichiers. (Détection : Hachage SHA256 : 75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b)
- Surveiller les modifications des clés de registre de la base de données des tâches planifiées (TaskCache) pour détecter toute tentative de persistance via des tâches système. (Détection : Sysmon Event ID 12/13, filtrer sur les chemins de registre : HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks)
- Durcir les politiques de sécurité pour limiter les droits d'écriture des utilisateurs standards sur les clés de registre critiques de l'environnement et du planificateur de tâches, réduisant ainsi la surface d'attaque pour la persistance.
- Mettre en place une surveillance des appels d'API de manipulation de registre (ex: RegSetValueEx) pour détecter les écritures dans les chemins de persistance connus (UserInit, TaskCache).

## Incertitudes

- L'attribution de la modification de la clé HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo est attribuée à 'service_window', ce qui rend l'intention de cette modification incertaine sans contexte supplémentaire.
- Bien que le nom du fichier soit un script de logon, les observations ne montrent que des écritures de registre et non l'exécution effective du script PowerShell.
