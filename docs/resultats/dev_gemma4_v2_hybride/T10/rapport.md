# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute des modifications de registre étendues. Ces modifications visent spécifiquement la configuration de mécanismes de traçage PowerShell (FileTracing, ConsoleTracing, etc.) sous deux clés différentes (`powershell_RASAPI32` et `powershell_RASMANCS`). De plus, l'échantillon tente d'interagir avec le domaine `update.malsight.lab`. L'ensemble des actions observées est centré sur la modification de la configuration système et la préparation d'une communication réseau.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Configuration des mécanismes de traçage PowerShell | `L'échantillon écrit de multiples clés de registre pour configurer le traçage de PowerShell, affectant les chemins HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32 et HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS. Les modifications incluent :` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` | fichier |
| md5 | `ddeb822a26e2e57bca8f7dbbff7e8468` | fichier |
| url | `http://update.malsight.lab/outil.txt` | extraction |
| domain | `update.malsight.lab` | extraction |
| file_path | `C:\travail\outil.txt` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\ConsoleTracingMask` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileTracingMask` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\MaxFileSize` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\ConsoleTracingMask` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableAutoFileTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileTracingMask` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\MaxFileSize` | extraction |
| registry_key | `HKLM\Software\Microsoft\Tracing\powershell_RASAPI32` | extraction |
| registry_key | `HKLM\Software\Microsoft\Tracing\powershell_RASMANCS` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `Invoke-WebRequest` | reseau | static_string | code : Invoke-WebRequest -Uri $Url -OutFile $Fichier -UseBasicParsing -TimeoutSec 10 |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | medium | L'échantillon interagit avec le domaine `update.malsight.lab` (sysmon). |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre associées au traçage de PowerShell (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\*`) pour détecter toute tentative d'activation ou de désactivation de la journalisation de session ou de console. (Défense/Durcissement)
- Mettre en place des règles de détection (Sysmon/EDR) pour alerter sur l'écriture ou la modification des clés de registre listées, en particulier celles contrôlant le traçage de PowerShell (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing`). (Détection)
- Bloquer ou surveiller strictement les communications sortantes vers les domaines non sollicités ou suspects, tels que `update.malsight.lab`, en utilisant des listes de contrôle DNS ou des pare-feu réseau. (Détection/Durcissement)
- Effectuer une analyse de comportement des processus qui accèdent ou modifient les clés de registre de traçage de PowerShell, car ces modifications peuvent indiquer une tentative d'évasion de la détection. (Détection)
- Mettre en place des mécanismes de détection basés sur les hachages (SHA256: `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681`) et les chemins de fichiers (`C:\travail\outil.txt`) pour identifier les artefacts potentiels. (Détection)

## Incertitudes

- Le rôle exact des modifications de registre est inconnu sans contexte d'exécution. Bien que ces clés soient utilisées pour le traçage, leur modification par l'échantillon pourrait être une tentative de détection ou de persistance.
- Aucune activité réseau réussie n'est observée ; l'interaction avec `update.malsight.lab` est considérée comme une tentative de communication.
