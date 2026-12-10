# Rapport d'analyse : T13_persistance_runonce.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `7d4711b61bbb454c40becacb4d4d977c58d2a53dada7719ba2295466a30debd3` |
| MD5 | `c27481a7da976f92a8326eb38db40d83` |
| Type | unknown |
| Taille | 1307 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T13_persistance_runonce.ps1`) qui exécute des modifications sur le Registre Windows. L'action principale observée est la création de clés de persistance dans la zone `RunOnce` de l'utilisateur courant. Aucune activité réseau ou autre comportement malveillant n'a été observé. L'échantillon tente d'assurer sa persistance en modifiant des clés de démarrage du système.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement de la persistance via la modification des clés de démarrage du Registre. | `L'échantillon écrit des valeurs dans les clés suivantes du Registre, ce qui est attribué au processus `powershell.exe (7772)` et est observé dans le `sample_tree`.` | observé |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | L'échantillon modifie les clés de Registre suivantes : HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce et HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\MalsightTest13. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Surveiller les modifications des clés de registre de démarrage critiques, en particulier les chemins `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` et ses sous-clés, pour détecter toute écriture non sollicitée (Détection Sysmon/Audit).
- Mettre en place des règles de détection (YARA/Sigma) basées sur les hachages SHA256 (7d4711b61bbb454c40becacb4d4d977c58d2a53dada7719ba2295466a30debd3) et MD5 (c27481a7da976f92a8326eb38db40d83) pour identifier l'exécution de ces fichiers, même si leur emplacement est modifié (Détection).
- Durcir les permissions de registre pour limiter l'écriture dans les chemins de démarrage utilisateur (`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`) aux processus système de confiance uniquement (Durcissement).
- Effectuer des analyses de comportement pour détecter les processus qui tentent d'écrire des clés de registre de persistance sans déclencheur utilisateur évident (Détection).

## Incertitudes

- Aucune signalée.
