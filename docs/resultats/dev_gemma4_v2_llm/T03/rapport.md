# Rapport d'analyse : T03_service.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `bd8fd8f188f1c0310a195806b74e512c7fb0eacca6daeadbf2dafa54c2ffa01f` |
| MD5 | `bbe26e04013dda9baceada038738c305` |
| Type | unknown |
| Taille | 942 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T03_service.ps1`), est associé à des modifications de registre qui définissent une nouvelle entrée de service Windows. Ces modifications sont attribuées à `services.exe` et visent de manière persistante la création d'un service nommé 'MalsightTest'. Aucune activité réseau ou autre comportement n'a été observé.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création ou modification d'une entrée de service Windows pour assurer la persistance. | `Les modifications suivantes de clés de registre ont été observées : 
- HKLM\System\CurrentControlSet\Services\MalsightTest (Création de la clé principale)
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
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | persistence, privilege-escalation | medium | Modification des clés de registre pour définir un service : HKLM\System\CurrentControlSet\Services\MalsightTest |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de services critiques dans le registre (HKLM\System\CurrentControlSet\Services) pour détecter l'ajout de services non autorisés ou malveillants.
- Appliquer le principe du moindre privilège (Least Privilege) pour les comptes utilisateurs et les processus qui ont le droit de créer ou de modifier des services système.
- Mettre en place des règles de détection (Sysmon/EDR) pour alerter sur l'écriture de clés de registre spécifiques sous HKLM\System\CurrentControlSet\Services, en particulier celles qui ne correspondent pas à des applications connues et légitimes.

## Incertitudes

- L'attribution des modifications de registre est marquée comme 'service_window' et provient de 'services.exe (852)', ce qui suggère que l'action est soit une activité normale du système, soit qu'elle est déclenchée par un mécanisme de service, mais la preuve directe que l'échantillon a initié cette séquence est indirecte.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-ACC
- ID D3FEND absent du cache retiré d'une recommandation : D3-MON
