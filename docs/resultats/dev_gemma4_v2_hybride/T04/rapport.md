# Rapport d'analyse : T04_script_logon.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` |
| MD5 | `79df13f3d86a8156fb0bc208fd4c1536` |
| Type | unknown |
| Taille | 998 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T04_script_logon.ps1`) qui exécute des modifications de registre visant à établir une persistance système. Il modifie en premier lieu une variable d'environnement utilisateur pour exécuter un script au niveau du logon, et en second lieu, il écrit des données dans la cache de tâches planifiées du système. Ces actions indiquent une tentative de persistance et d'exécution automatique au démarrage ou à la connexion de l'utilisateur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de persistance via la variable d'environnement de logon utilisateur. | `Écriture de la clé de registre `HKCU\Environment\UserInitMprLogonScript` par `powershell.exe (8064)`.` | observé |
| Modification des données de la cache de tâches planifiées du système. | `Écriture de la clé de registre `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` par `svchost.exe (1448)`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `75f147e378deae3f4ad4f4bf64b5367f4e8bc203a47b2dfcb114510d54c9a37b` | fichier |
| md5 | `79df13f3d86a8156fb0bc208fd4c1536` | fichier |
| registry_key | `HKCU\Environment\UserInitMprLogonScript` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $Cle -Name $Nom -Value $cible -PropertyType String -Force \| Out-Null |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Logon Script (Windows) | persistence, privilege-escalation | rule | high | règle R-T1037.001-registre : HKCU\Environment\UserInitMprLogonScript (powershell.exe (8064)) |

## Suggestions à valider par l'analyste

- Aucune.

## Contre-mesures D3FEND

Contre-mesures défensives [MITRE D3FEND](https://d3fend.mitre.org) associées aux techniques
ATT&CK retenues (source : d3fend, cache local ; IDs vérifiés).

| Technique ATT&CK | Contre-mesure D3FEND | Tactique | Artefact |
| --- | --- | --- | --- |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-FE File Encryption](https://d3fend.mitre.org/technique/d3f:FileEncryption/) | Harden | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-DA Dynamic Analysis](https://d3fend.mitre.org/technique/d3f:DynamicAnalysis/) | Detect | Executable File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-EFA Emulated File Analysis](https://d3fend.mitre.org/technique/d3f:EmulatedFileAnalysis/) | Detect | Executable File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-FA File Analysis](https://d3fend.mitre.org/technique/d3f:FileAnalysis/) | Detect | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-FIM File Integrity Monitoring](https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/) | Detect | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-CF Content Filtering](https://d3fend.mitre.org/technique/d3f:ContentFiltering/) | Isolate | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-CM Content Modification](https://d3fend.mitre.org/technique/d3f:ContentModification/) | Isolate | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-CQ Content Quarantine](https://d3fend.mitre.org/technique/d3f:ContentQuarantine/) | Isolate | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-EAL Executable Allowlisting](https://d3fend.mitre.org/technique/d3f:ExecutableAllowlisting/) | Isolate | Executable File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-EDL Executable Denylisting](https://d3fend.mitre.org/technique/d3f:ExecutableDenylisting/) | Isolate | Executable File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-LFP Local File Permissions](https://d3fend.mitre.org/technique/d3f:LocalFilePermissions/) | Isolate | File |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | [D3-RFAM Remote File Access Mediation](https://d3fend.mitre.org/technique/d3f:RemoteFileAccessMediation/) | Isolate | File |

## Recommandations

- Surveiller les modifications des clés de registre de démarrage utilisateur et système, en particulier `HKCU\Environment\UserInitMprLogonScript`, pour détecter les mécanismes de persistance non autorisés (D3-FIM).
- Mettre en place des politiques de durcissement pour restreindre l'écriture dans les clés de registre de session utilisateur (ex: `HKCU\Environment\UserInitMprLogonScript`) aux processus et utilisateurs de confiance uniquement (D3-FIM).
- Utiliser des mécanismes de contrôle d'application (Allowlisting/Denylisting) pour limiter l'exécution de scripts PowerShell ou d'exécutables non signés ou non requis au démarrage de la session (D3-EAL).
- Surveiller les tentatives d'exécution de scripts via des chemins de registre de logon pour détecter les comportements anormaux (D3-FIM).

## Incertitudes

- L'attribution de la modification de la clé `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` est attribuée à `service_window` (svchost.exe), ce qui pourrait indiquer une activité de fond de Windows ou une exécution déclenchée par un service, et non directement par le processus principal de l'échantillon.
- Le script est un fichier PowerShell (`.ps1`), mais le contenu exact et la logique d'exécution des commandes ne sont pas détaillés dans les observations fournies.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1547.001
