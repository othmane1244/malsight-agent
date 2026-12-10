# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T03_service.ps1`), a été observé en train de modifier le registre Windows pour créer ou configurer un service système nommé 'MalsightTest'. Toutes les modifications de registre ont été attribuées au processus `services.exe` (852) et sont considérées comme des activités de fond de Windows (`service_window`). Aucune activité réseau ou de fichier n'a été observée. L'objectif principal de l'échantillon, basé sur les données, est d'établir une persistance système via la création d'un service.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et configuration d'un service système persistant. | `Les clés de registre suivantes ont été écrites ou modifiées : 
- HKLM\System\CurrentControlSet\Services\MalsightTest
- HKLM\System\CurrentControlSet\Services\MalsightTest\Type
- HKLM\System\CurrentControlSet\Services\MalsightTest\Start
- HKLM\System\CurrentControlSet\Services\MalsightTest\ErrorControl
- HKLM\System\CurrentControlSet\Services\MalsightTest\ImagePath
- HKLM\System\CurrentControlSet\Services\MalsightTest\DisplayName
- HKLM\System\CurrentControlSet\Services\MalsightTest\ObjectName` | observé |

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

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | persistence, privilege-escalation | medium | Modification des clés de registre pour définir un service système : HKLM\System\CurrentControlSet\Services\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place des règles de détection (Sysmon/Sigma) pour surveiller la création de services système dans le registre, en ciblant spécifiquement les clés associées à 'MalsightTest'.
- Implémenter des signatures de hachage (YARA/Sigma) pour détecter les fichiers correspondant aux hachages SHA256 et MD5 observés.
- Durcir le système en limitant les droits d'écriture au niveau de la clé de registre HKLM\System\CurrentControlSet\Services, afin de prévenir l'installation de services non autorisés.

## Incertitudes

- L'attribution des modifications de registre (création du service) est attribuée à `services.exe` (service_window), et non directement au processus de l'échantillon. Il est incertain si l'échantillon a exécuté une commande qui a déclenché cette activité ou s'il s'agit d'une activité de fond de Windows.
