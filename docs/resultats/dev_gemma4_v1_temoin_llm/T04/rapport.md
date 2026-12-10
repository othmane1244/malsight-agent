# Rapport d'analyse : T04_script_logon.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` |
| MD5 | `79df13f3d86a8156fb0bc208fd4c1536` |
| Type | unknown |
| Taille | 998 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, est observé en train de modifier des points de persistance critiques du système d'exploitation. Il écrit des valeurs dans des clés de registre associées aux scripts de connexion utilisateur et au cache des tâches planifiées système. Ces actions indiquent une tentative d'établissement de persistance au niveau du système ou de l'utilisateur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des scripts de connexion utilisateur (User Logon Script) | `HKCU\Environment\UserInitMprLogonScript` | observé |
| Modification du cache des tâches planifiées système | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | observé |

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

- Aucune.

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre associées aux scripts de connexion utilisateur (ex: HKCU\Environment\UserInitMprLogonScript) pour détecter toute modification non autorisée (Détection Sysmon Event ID 13).
- Mettre en place des règles de détection basées sur les hachages SHA256 et MD5 fournis pour identifier l'exécution de l'échantillon (Détection YARA/Sigma).
- Surveiller les modifications des clés de registre dans les chemins de cache de tâches planifiées (ex: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\*) pour détecter les tentatives de persistance via des tâches planifiées.
- Surveiller les tentatives d'accès ou de modification des chemins de registre spécifiques listés dans les IOCs, même en l'absence de comportement malveillant évident.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1547.001
- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1053.005
