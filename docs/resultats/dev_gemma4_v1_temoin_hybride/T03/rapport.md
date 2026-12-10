# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell nommé `T03_service.ps1`. L'analyse dynamique révèle que des modifications de registre ont été effectuées, visant à créer ou modifier une définition de service Windows. Il est important de noter que toutes les modifications de registre observées sont attribuées au processus système `services.exe (852)`, et non directement au script PowerShell lui-même. Le comportement principal observé est la persistance système via la création d'une entrée de service.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création ou modification d'une définition de service Windows pour la persistance. | `Les clés de registre suivantes ont été écrites sous HKLM\System\CurrentControlSet\Services\MalsightTest : 
- HKLM\System\CurrentControlSet\Services\MalsightTest", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\Type", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\Start", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\ErrorControl", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\DisplayName", 
- HKLM\System\CurrentControlSet\Services\MalsightTest\ObjectName"` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` | fichier |
| md5 | `bbe26e04013dda9baceada038738c305` | fichier |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\DisplayName` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\ErrorControl` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\ObjectName` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\Start` | extraction |
| registry_key | `HKLM\System\CurrentControlSet\Services\MalsightTest\Type` | extraction |

## API sensibles

| API | Catégorie | Source |
| --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | persistence, privilege-escalation | rule | high | règle R-T1543.003-registre : HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath (services.exe (852)) |

## Suggestions à valider par l'analyste

- Aucune.

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-SCP System Configuration Permissions](https://d3fend.mitre.org/technique/d3f:SystemConfigurationPermissions/) | Harden | System Configuration Database |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-RD Restore Database](https://d3fend.mitre.org/technique/d3f:RestoreDatabase/) | Restore | Database |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-DI Data Inventory](https://d3fend.mitre.org/technique/d3f:DataInventory/) | Model | Database |

## Recommandations

- Détection (Sysmon/Auditd) : Surveiller les écritures de registre dans la clé `HKLM\System\CurrentControlSet\Services` pour détecter la création ou la modification de services non autorisés. Les clés spécifiques à surveiller incluent `HKLM\System\CurrentControlSet\Services\MalsightTest\*`.
- Durcissement : Appliquer des permissions de configuration système strictes sur les clés de services critiques. Limiter l'écriture de registre aux chemins de services système uniquement aux processus et utilisateurs ayant un besoin métier avéré (D3-SCP).
- Détection (YARA/Sigma) : Créer des règles de détection basées sur les chaînes de caractères et les clés de registre associées à l'installation de services, en ciblant spécifiquement le nom de service `MalsightTest` et son chemin d'exécution `services.exe` (D3-SCP).
- Remédiation : Mettre en place des mécanismes de restauration de configuration système (D3-SCP) pour annuler rapidement les modifications de services malveillants détectées dans le registre.

## Incertitudes

- L'attribution des modifications de registre est faite à `services.exe (852)` (service_window), et non directement au script PowerShell `T03_service.ps1` (sample_tree). Il est incertain si le script a déclenché cette action ou si l'action est une activité de fond de Windows.
- Le but réel du service créé (MalsightTest) et la nature du chemin spécifié dans `ImagePath` ne sont pas clairs sans analyse de l'exécution complète du service.
