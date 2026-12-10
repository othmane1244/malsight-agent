# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, a principalement interagi avec le registre Windows pour modifier de manière exhaustive les paramètres de traçage de PowerShell (PowerShell Tracing) sous les clés `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS`. Ces modifications concernent l'activation/désactivation de différents types de traçage (fichier, console, auto) et la définition de limites (taille maximale, répertoire). De plus, l'échantillon a effectué une tentative de communication réseau vers le domaine `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des paramètres de traçage PowerShell | `Les valeurs suivantes ont été écrites dans le registre par powershell.exe (1144) : 
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileTracingMask
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\ConsoleTracingMask
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\MaxFileSize
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableAutoFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileTracingMask
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\ConsoleTracingMask
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\MaxFileSize
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory` | observé |
| Tentative de communication réseau | `Le domaine `update.malsight.lab` a été observé dans les sources sysmon.` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | Modification de multiples clés de registre, incluant : 
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableAutoFileTracing
- HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées au traçage de PowerShell (ex: HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\*). Toute modification non initiée par l'administrateur doit être considérée comme suspecte, car ces clés peuvent être utilisées pour masquer ou rediriger les logs d'activité.
- Mettre en place une surveillance réseau (DNS et HTTP) pour détecter les tentatives de communication avec des domaines non répertoriés ou des domaines de type 'update' (ex: update.malsight.lab).
- Durcir les permissions de registre sur les chemins de traçage de PowerShell (HKLM\SOFTWARE\Microsoft\Tracing\*). Seuls les processus système de confiance devraient avoir le droit d'écriture sur ces clés.
- Intégrer les hachages SHA256 (f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681) et MD5 (ddeb822a26e2e57bca8f7dbbff7e8468) dans les listes de blocage (blacklist) des systèmes EDR/antivirus.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1685 (aucune valeur reconnaissable)
