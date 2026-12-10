# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute deux types d'actions principales : la modification de clés de registre système et une tentative de communication réseau. L'activité de registre consiste à écrire de multiples valeurs de configuration sous les chemins `HKLM\Software\Microsoft\Tracing\powershell_RASAPI32` et `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS`. Ces modifications concernent les paramètres de traçage de PowerShell (FileTracing, ConsoleTracing, etc.). De plus, l'échantillon tente d'établir une communication avec le domaine `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification des paramètres de traçage de PowerShell via le registre. | `L'échantillon écrit de multiples valeurs de configuration sous les clés suivantes : 
- `HKLM\Software\Microsoft\Tracing\powershell_RASAPI32` (ex: `EnableFileTracing`, `FileTracingMask`, `MaxFileSize`) 
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS` (ex: `EnableFileTracing`, `FileTracingMask`, `MaxFileSize`)` | observé |
| Tentative de communication réseau avec un domaine externe. | `Le processus `powershell.exe (1144)` a interagi avec le domaine `update.malsight.lab`.` | observé |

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
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | Modification de clés de registre multiples (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing`). |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | medium | Tentative de résolution/communication avec le domaine `update.malsight.lab`. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre associées au traçage de PowerShell (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\*`) pour détecter toute tentative de désactivation ou de modification des paramètres de journalisation.
- Mettre en place une surveillance réseau pour détecter toute tentative de communication avec le domaine `update.malsight.lab`.
- Appliquer le principe du moindre privilège pour les processus et les utilisateurs afin de limiter l'écriture dans les clés de registre système critiques.
- Surveiller les tentatives de modification des clés de registre de traçage pour s'assurer que les mécanismes de journalisation de PowerShell restent actifs et non altérés.

## Incertitudes

- Le but exact des modifications de registre est incertain. Bien que l'écriture de ces clés soit observée, l'intention (désactiver, modifier ou simplement vérifier les paramètres de traçage) n'est pas explicitement déterminée par les données.
- L'activité réseau est une tentative de communication (DNS/connexion) et non une communication établie avec succès, car aucune preuve de réponse ou de données échangées n'est fournie.

## Affirmations rejetées par le vérificateur

- ID D3FEND absent du cache retiré d'une recommandation : D3-REG
- ID D3FEND absent du cache retiré d'une recommandation : D3-NET
- ID D3FEND absent du cache retiré d'une recommandation : D3-PRIV
