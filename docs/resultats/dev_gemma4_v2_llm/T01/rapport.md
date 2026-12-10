# Rapport d'analyse : T01_persistance_run.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` |
| MD5 | `a28653ca8cf8274a353b629a62c4d1b6` |
| Type | unknown |
| Taille | 2146 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, exécuté via `powershell.exe`, a démontré trois activités principales : l'établissement d'une persistance système en modifiant une clé de registre de démarrage utilisateur, l'écriture d'un fichier local sur le disque, et une tentative de résolution DNS vers un domaine spécifique. Aucune communication réseau établie n'a été confirmée, toutes les activités réseau étant considérées comme des tentatives.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Établissement d'une persistance système via une clé de registre de démarrage utilisateur. | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | observé |
| Écriture d'un fichier local sur le système de fichiers. | `C:\travail\malsight_test.txt` | observé |
| Tentative de communication réseau (résolution DNS). | `test.malsight.lab` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e` | fichier |
| md5 | `a28653ca8cf8274a353b629a62c4d1b6` | fichier |
| domain | `test.malsight.lab` | extraction |
| file_path | `C:\travail\malsight_test.txt` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest` | extraction |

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
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | persistence, privilege-escalation | medium | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry | defense-impairment, persistence | medium | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | command-and-control | low | test.malsight.lab |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance réseau pour détecter toute tentative de résolution DNS ou de connexion vers le domaine 'test.malsight.lab'.
- Surveiller les modifications de clés de registre dans la section Run de l'utilisateur actuel, en particulier la clé 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest', pour détecter des exécutions persistantes non autorisées.
- Intégrer les hachages SHA256 ('fa227aed8895a3786b1bf853bcbc5f43fafbc6fe6854fb65cb6a34476dc1cb6e') et MD5 ('a28653ca8cf8274a353b629a62c4d1b6') dans les systèmes de détection d'intrusion (IDS/EDR) pour bloquer l'exécution de ces fichiers.
- Surveiller l'écriture ou la modification du fichier 'C:\travail\malsight_test.txt' pour détecter des activités suspectes liées à ce chemin.

## Incertitudes

- Le rôle exact de la clé de registre 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest' n'est pas déterminé, mais elle est utilisée pour l'exécution automatique au démarrage.
- L'activité réseau observée est uniquement une tentative de résolution DNS et ne confirme pas une connexion établie ou un échange de données.
- Nom ATT&CK corrigé pour T1071.001 : « Application Layer Protocol: DNS » -> « Web Protocols » (base officielle)
