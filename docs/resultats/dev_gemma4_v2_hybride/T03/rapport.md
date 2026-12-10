# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T03_service.ps1`), a été observé modifiant des clés de registre critiques pour établir une persistance système. L'activité principale consiste à créer ou modifier la définition d'un service Windows nommé `MalsightTest` sous la clé `HKLM\System\CurrentControlSet\Services\MalsightTest`. Cette modification est attribuée à `services.exe` et vise à configurer les paramètres de démarrage et le chemin d'exécution du service.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création ou modification d'un service Windows pour la persistance. | `Les modifications de registre suivantes ont été observées : 
- Création de la clé de service : `HKLM\System\CurrentControlSet\Services\MalsightTest`
- Définition des paramètres de service : `HKLM\System\CurrentControlSet\Services\MalsightTest\Type`, `HKLM\System\CurrentControlSet\Services\MalsightTest\Start`, `HKLM\System\CurrentControlSet\Services\MalsightTest\ErrorControl`, `HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath`, `HKLM\System\CurrentControlSet\Services\MalsightTest\DisplayName`, `HKLM\System\CurrentControlSet\Services\MalsightTest\ObjectName`` | observé |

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

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath |

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-SCP System Configuration Permissions](https://d3fend.mitre.org/technique/d3f:SystemConfigurationPermissions/) | Harden | System Configuration Database |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-RD Restore Database](https://d3fend.mitre.org/technique/d3f:RestoreDatabase/) | Restore | Database |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [D3-DI Data Inventory](https://d3fend.mitre.org/technique/d3f:DataInventory/) | Model | Database |

## Recommandations

- Détection : Surveiller les modifications des clés de registre sous HKLM\System\CurrentControlSet\Services. Une alerte doit être déclenchée lors de l'écriture de nouvelles clés de service (ex: HKLM\System\CurrentControlSet\Services\MalsightTest) ou de la modification des valeurs 'ImagePath', 'Start', ou 'Type' pour des services non reconnus. (D3-DI)
- Durcissement : Appliquer le principe du moindre privilège pour les modifications du registre système. Restreindre l'écriture des clés de services critiques (HKLM\System\CurrentControlSet\Services) aux comptes système ou aux processus hautement fiables. (D3-SCP)
- Remédiation : Maintenir une liste de référence (baseline) des services système légitimes. En cas de détection d'un service non documenté ou d'une modification de service, le système doit pouvoir restaurer l'état précédent des clés de registre affectées. (D3-SCP) (D3-RD)
- Détection : Utiliser des règles de surveillance (ex: Sysmon Event ID 13) pour détecter les tentatives d'écriture de fichiers exécutables dans des emplacements de services système (comme l'utilisation de 'services.exe' pour un service non standard).
- Durcissement : Limiter les droits d'exécution des processus qui peuvent interagir avec les API de création de services (ex: `CreateServiceA`/`CreateServiceW`) aux seuls processus système nécessaires.

## Incertitudes

- Aucune signalée.
