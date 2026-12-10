# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute des modifications étendues du registre système. Ces modifications visent spécifiquement à activer et configurer divers mécanismes de traçage de PowerShell (FileTracing, ConsoleTracing, AutoFileTracing) sous les clés `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS`. De plus, l'échantillon tente d'établir une communication avec le domaine externe `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des paramètres de traçage de PowerShell | `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableAutoFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\ConsoleTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\MaxFileSize, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableAutoFileTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\ConsoleTracingMask, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\MaxFileSize, HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory` | inféré |
| Tentative de communication réseau avec un domaine externe | `domain: update.malsight.lab` | observé |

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

- Aucune.

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre système critiques, en particulier celles associées aux mécanismes de traçage (ex: HKLM\SOFTWARE\Microsoft\Tracing\*), pour détecter toute tentative d'activation ou de désactivation non autorisée de la journalisation de PowerShell.
- Mettre en place des règles de détection (Sysmon/Audit) pour alerter sur les tentatives de connexion réseau vers des domaines ou des URL non reconnus ou suspects, tels que 'update.malsight.lab'.
- Durcir les permissions de registre pour limiter l'écriture dans les chemins de traçage PowerShell, sauf pour les processus système légitimes.

## Incertitudes

- Brouillon LLM partiellement invalide : 1 élément(s) incomplet(s) écarté(s) (attack : {"id": "T1059."})

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1584.001 (technique d'avant la compromission, non observable dans le labo)
- Preuve sans rapport avec la technique, rejetée : T1584.002 (technique d'avant la compromission, non observable dans le labo)
