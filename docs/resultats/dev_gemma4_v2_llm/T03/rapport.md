# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T03_service.ps1`), a été observé en train de modifier de manière structurée des clés de registre critiques du système d'exploitation. L'action principale est la création ou la modification d'une entrée de service Windows nommée `MalsightTest` sous `HKLM\System\CurrentControlSet\Services`. Ces modifications sont typiques des mécanismes de persistance visant à intégrer un composant au démarrage du système.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création ou modification d'un service Windows persistant via le registre. | `Les clés suivantes ont été écrites ou modifiées dans le registre : 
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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `sc.exe` | persistance | static_string | code : & sc.exe delete $Nom \| Out-Null |
| `New-Service` | persistance | static_string | code : New-Service -Name $Nom -DisplayName 'MalSight Test' -StartupType Manual ` |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | persistence, privilege-escalation | medium | Modification des clés de registre pour définir un service Windows : HKLM\System\CurrentControlSet\Services\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de services critiques dans le registre (HKLM\System\CurrentControlSet\Services) pour détecter toute création ou modification non autorisée de services : Détection (Sysmon Event ID 12/13 ou équivalent).
- Durcir les permissions de l'écriture sur les chemins de services critiques du registre pour limiter les utilisateurs ou processus capables d'installer de nouveaux services : Durcissement.
- Mettre en place des règles de détection (YARA/Sigma) basées sur la présence de ces clés de registre spécifiques (HKLM\System\CurrentControlSet\Services\MalsightTest) pour identifier les artefacts de persistance : Détection.
- Analyser les processus qui accèdent ou modifient les clés de registre de services pour déterminer l'origine de l'activité : Surveillance.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
