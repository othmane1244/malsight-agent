# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell nommé T03_service.ps1, n'a pas d'appels API ou de règles CAPA détectables. L'activité observée consiste en la modification de clés de registre critiques sous `HKLM\System\CurrentControlSet\Services` par le processus système `services.exe`. Ces modifications définissent et configurent un nouveau service système nommé 'MalsightTest'. L'activité est limitée à l'écriture de clés de registre et ne révèle aucune communication réseau ou exécution de code externe directe par l'échantillon lui-même.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et configuration d'un service système Windows via le registre. | `Les clés suivantes ont été écrites dans le registre, définissant le service 'MalsightTest' : 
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
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | persistence, privilege-escalation | medium | Modification de clés de registre sous HKLM\System\CurrentControlSet\Services pour définir un nouveau service système. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre dans la branche HKLM\System\CurrentControlSet\Services, en particulier la création ou la modification de services non standard, pour détecter les tentatives de persistance.
- Mettre en place des règles de détection (Sysmon/Sigma) pour alerter sur l'écriture de clés de registre dans HKLM\System\CurrentControlSet\Services, en particulier celles qui définissent un chemin d'exécution (ImagePath) pointant vers des exécutables inhabituels.
- Effectuer un durcissement des droits d'écriture sur les clés de services critiques de Windows pour limiter la capacité des processus non système à créer ou modifier des services.

## Incertitudes

- L'attribution des écritures de registre au processus `services.exe` (service_window) ne prouve pas que l'échantillon T03_service.ps1 est la cause directe de ces modifications, bien que l'activité soit séquentielle.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-SVC
- ID D3FEND absent du cache retiré d'une recommandation : D3-SVC
