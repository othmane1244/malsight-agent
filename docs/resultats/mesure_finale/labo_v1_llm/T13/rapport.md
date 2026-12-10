# Rapport d'analyse : T13_persistance_runonce.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `7d4711b61bbb454c40becacb4d4d977c58d2a53dada7719ba2295466a30debd3` |
| MD5 | `c27481a7da976f92a8326eb38db40d83` |
| Type | unknown |
| Taille | 1307 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T13_persistance_runonce.ps1`) qui exécute des opérations d'écriture dans le registre Windows. Le comportement principal observé est la création ou la modification de clés de registre sous la séquence `RunOnce`, une méthode courante de persistance système. L'activité est entièrement attribuée à l'exécution du processus `powershell.exe` par l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établit une persistance en écrivant des clés de registre dans le chemin RunOnce. | `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\MalsightTest13` | inféré |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `7d4711b61bbb454c40becacb4d4d977c58d2a53dada7719ba2295466a30debd3` | fichier |
| md5 | `c27481a7da976f92a8326eb38db40d83` | fichier |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\MalsightTest13` | extraction |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage (RunOnce, Run) en utilisant Sysmon ou des outils EDR. Toute écriture dans ces clés doit être considérée comme suspecte et nécessiter une investigation immédiate. (Détection)
- Appliquer le principe du moindre privilège (PoLP) en limitant les droits d'écriture aux clés de registre de démarrage critiques (ex: HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce) aux seuls processus système de confiance. (Durcissement)
- Mettre en place des politiques de nettoyage régulières pour vérifier et supprimer les entrées de persistance non sollicitées dans les clés RunOnce, en particulier celles créées par des applications non système. (Remédiation)

## Incertitudes

- Aucune signalée.
