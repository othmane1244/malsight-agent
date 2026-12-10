# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell qui exécute des modifications étendues dans le registre Windows. Ces modifications consistent à configurer et à activer plusieurs paramètres de traçage PowerShell (FileTracing, ConsoleTracing, etc.) sous les clés `powershell_RASAPI32` et `powershell_RASMANCS`. De plus, l'échantillon tente de communiquer avec le domaine `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Configuration des mécanismes de traçage PowerShell | `L'échantillon écrit de multiples valeurs de registre sous les chemins `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS`. Ces écritures incluent la configuration des paramètres de traçage tels que `EnableFileTracing`, `EnableAutoFileTracing`, `EnableConsoleTracing`, `FileTracingMask`, `ConsoleTracingMask`, `MaxFileSize`, et `FileDirectory`.` | observé |
| Tentative de communication réseau externe | `L'échantillon a interagi avec le domaine `update.malsight.lab` (source : sysmon).` | observé |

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
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | medium | Le domaine `update.malsight.lab` a été observé via sysmon, suggérant une tentative de résolution DNS. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Détection : Mettre en place des règles de surveillance (Sysmon/Sigma) pour détecter toute modification ou lecture des clés de registre associées au traçage PowerShell, notamment : HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\* et HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\*.
- Durcissement : Limiter les droits d'écriture sur les clés de registre de traçage PowerShell pour les utilisateurs non-administrateurs, afin de prévenir la modification des paramètres de logging par des processus non fiables.
- Détection : Bloquer au niveau du pare-feu ou de la proxy tout trafic sortant vers le domaine 'update.malsight.lab' et l'URL 'http://update.malsight.lab/outil.txt'.
- Détection : Surveiller la création de fichiers dans le chemin 'C:\travail\outil.txt' et les tentatives de téléchargement de fichiers depuis des sources non autorisées.
- Remédiation : Mettre à jour les signatures antivirus et EDR avec les hachages SHA256 (f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681) et MD5 (ddeb822a26e2e57bca8f7dbbff7e8468) pour bloquer l'exécution de l'échantillon.

## Incertitudes

- L'activité réseau observée avec le domaine `update.malsight.lab` est une tentative, car aucune preuve de résolution IP réussie, de connexion établie ou d'échange de données n'a été fournie dans les données d'analyse.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-NET
- ID D3FEND absent du cache retiré d'une recommandation : D3-FILE
- ID D3FEND absent du cache retiré d'une recommandation : D3-HASH
