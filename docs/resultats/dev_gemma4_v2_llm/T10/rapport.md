# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute une série de modifications de registre étendues. Ces modifications ciblent spécifiquement les paramètres de traçage de PowerShell (PowerShell Tracing API) sous les clés `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS`. De plus, l'échantillon interagit avec le domaine `update.malsight.lab`. L'ensemble des actions suggère une tentative de configuration ou de modification des mécanismes de journalisation du système, potentiellement pour des raisons d'évasion ou de préparation d'un environnement de travail spécifique.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des paramètres de traçage de PowerShell | `L'échantillon écrit de multiples valeurs de registre pour configurer le traçage de PowerShell, incluant : 
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory`
(Et d'autres clés similaires pour les masques, les tailles maximales, etc.)` | observé |
| Tentative d'interaction avec un domaine externe | `Le domaine `update.malsight.lab` a été observé via Sysmon.` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | L'échantillon modifie de nombreuses clés de registre, par exemple : `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory`. |
| [T1685](https://attack.mitre.org/techniques/T1685/) | Disable or Modify Tools | defense-impairment | medium | La modification des paramètres de traçage de PowerShell (ex. : `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing`) peut être interprétée comme une tentative de modification des outils de journalisation du système. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées au traçage de PowerShell (ex: HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\*). Une surveillance des tentatives d'activation ou de désactivation de ces fonctionnalités peut aider à détecter des comportements de persistance ou de reconnaissance.
- Mettre en place une surveillance réseau (DNS et HTTP) pour détecter les communications sortantes vers des domaines non sollicités ou des adresses IP inconnues, en particulier celles associées à des mécanismes de téléchargement de fichiers (ex: update.malsight.lab).
- Surveiller la création de fichiers dans des répertoires utilisateurs ou temporaires (ex: C:\travail\). Les outils de sécurité devraient alerter sur l'écriture de fichiers non signés ou de types suspects dans ces zones.
- Intégrer les hachages SHA256 (f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681) et MD5 (ddeb822a26e2e57bca8f7dbbff7e8468) dans les listes de blocage (YARA/Sigma) pour une détection immédiate de l'échantillon.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059.010 (aucune valeur reconnaissable)
