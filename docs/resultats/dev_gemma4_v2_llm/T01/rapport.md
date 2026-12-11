# Rapport d'analyse : T01_persistance_run.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` |
| MD5 | `a28653ca8cf8274a353b629a62c4d1b6` |
| Type | unknown |
| Taille | 2146 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell (`T01_persistance_run.ps1`), exécute plusieurs actions visant à établir une persistance et à effectuer des communications réseau. Il modifie une clé de registre de démarrage utilisateur, crée un fichier local dans le répertoire `C:\travail\`, et tente de résoudre un nom de domaine externe (`test.malsight.lab`). Toutes les actions sont attribuées au processus `powershell.exe (7552)`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de persistance via une clé de registre de démarrage utilisateur. | `Modification de la clé de registre : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest`` | observé |
| Création d'un fichier local dans le répertoire de travail. | `Écriture de fichier : `C:\travail\malsight_test.txt`` | observé |
| Tentative de communication réseau ou de résolution DNS. | `Observation de domaine : `test.malsight.lab`` | inféré |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` | fichier |
| md5 | `a28653ca8cf8274a353b629a62c4d1b6` | fichier |
| domain | `test.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_test.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $CleRun -Name $NomRun -Value $Cible -PropertyType String -Force \| Out-Null |
| `Resolve-DnsName` | reseau | static_string | code : $r = Resolve-DnsName -Name $Domaine -DnsOnly -ErrorAction Stop |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | Modification de la clé de registre : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | Modification de la clé de registre : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage utilisateur (Run keys) pour détecter l'ajout de chemins ou de valeurs inconnues, en particulier dans la clé `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
- Mettre en place une surveillance réseau (DNS et pare-feu) pour détecter toute tentative de résolution ou de connexion vers le domaine `test.malsight.lab`.
- Implémenter des règles de détection basées sur les hachages SHA256 (`fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e`) et MD5 (`a28653ca8cf8274a353b629a62c4d1b6`) pour bloquer l'exécution de fichiers connus.
- Surveiller les opérations d'écriture de fichiers dans des chemins spécifiques comme `C:\travail\malsight_test.txt` pour détecter des activités inhabituelles de création ou de modification de fichiers.

## Incertitudes

- L'activité réseau est limitée à l'observation d'un domaine (`test.malsight.lab`). Il n'y a aucune preuve de résolution DNS réussie, de connexion établie ou d'échange de données, ce qui rend la nature exacte de cette communication incertaine.
