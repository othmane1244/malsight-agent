# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute deux types d'actions principales : la modification intensive de clés de registre système et une tentative de communication réseau vers un domaine externe. Les modifications de registre visent spécifiquement la configuration du traçage PowerShell (PowerShell Tracing), ce qui pourrait être une étape de reconnaissance ou de préparation à une exfiltration de données. L'activité réseau observée est une tentative de résolution de domaine vers `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des paramètres de traçage PowerShell | `HKLM\Software\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\ConsoleTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\MaxFileSize, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableAutoFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\ConsoleTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\MaxFileSize, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory` | observé |
| Tentative de communication réseau vers un domaine externe | `update.malsight.lab` | observé |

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
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | update.malsight.lab |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées au traçage de PowerShell (ex: HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32) pour détecter toute tentative de désactivation ou de modification des politiques de journalisation (D3-LFP).
- Mettre en place des règles de détection (YARA/Sigma) pour bloquer ou alerter sur les tentatives de communication sortante vers des domaines non autorisés ou suspects, tels que update.malsight.lab.
- Durcir les politiques de sécurité pour restreindre l'écriture de fichiers dans des répertoires utilisateurs ou temporaires (ex: C:\travail) par des processus non fiables.
- Surveiller l'activité de création de fichiers et de modifications de clés de registre par des processus qui ne sont pas des outils système connus.

## Incertitudes

- Aucune signalée.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059.001 (aucune valeur reconnaissable)
