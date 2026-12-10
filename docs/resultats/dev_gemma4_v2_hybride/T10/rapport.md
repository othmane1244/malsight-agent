# Rapport d'analyse : T10_telechargement.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `f8a938c6909044c78ef5a18ef7436bb9eedc48c2370c256d0823a8b5c21d7681` |
| MD5 | `ddeb822a26e2e57bca8f7dbbff7e8468` |
| Type | unknown |
| Taille | 1322 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T10_telechargement.ps1`) qui exécute des modifications étendues du registre Windows. Ces modifications visent spécifiquement à configurer et activer divers mécanismes de traçage PowerShell (FileTracing, ConsoleTracing, AutoFileTracing) sous les chemins `powershell_RASAPI32` et `powershell_RASMANCS`. De plus, l'échantillon effectue une tentative de résolution DNS pour le domaine `update.malsight.lab`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Configuration des mécanismes de traçage PowerShell | `L'échantillon écrit de multiples clés de registre pour activer et configurer le traçage PowerShell, notamment : 
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableFileTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\EnableConsoleTracing`
- `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASMANCS\FileDirectory`` | observé |
| Tentative de communication réseau vers un domaine externe | `L'échantillon tente de résoudre le domaine `update.malsight.lab`.` | observé |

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
| [T1484](https://attack.mitre.org/techniques/T1484/) | Domain or Tenant Policy Modification | defense-impairment, privilege-escalation | medium | Modification de clés de registre liées à la configuration du traçage (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\FileDirectory`). |
| [T1556.007](https://attack.mitre.org/techniques/T1556/007/) | Hybrid Identity | defense-impairment, persistence, credential-access | medium | Modification de clés de registre liées au traçage de la console et des fichiers (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\EnableConsoleTracing`). |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre liées au traçage de PowerShell (ex: `HKLM\SOFTWARE\Microsoft\Tracing\powershell_RASAPI32\*`) pour détecter toute tentative de désactivation ou de modification des paramètres de traçage système. (Surveillance générale)
- Mettre en place des règles de détection réseau pour surveiller les communications sortantes vers le domaine `update.malsight.lab` ou l'URL `http://update.malsight.lab/outil.txt`. (Surveillance générale)
- Surveiller les écritures de fichiers dans des répertoires non standard ou temporaires, comme `C:\travail\`, en particulier lorsqu'elles sont associées à des processus non sollicités. (Surveillance générale)
- Analyser les processus qui accèdent et modifient de manière répétée les clés de registre de traçage pour déterminer si l'action est conforme aux politiques de sécurité établies. (Surveillance générale)

## Incertitudes

- L'activité réseau observée est une tentative de résolution DNS. Il n'y a aucune preuve d'une connexion établie ou d'un transfert de données réussi.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1584.002 (technique d'avant la compromission, non observable dans le labo)
