# Rapport d'analyse : T06_powershell_encode.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` |
| MD5 | `93e6808250a5e84400feff270ba03042` |
| Type | unknown |
| Taille | 1199 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, nommé T06_powershell_encode.ps1, exécute une séquence d'actions centrée sur l'utilisation de PowerShell. Le comportement principal observé est l'exécution d'une commande fortement encodée via `powershell.exe`. Suite à cette exécution, l'échantillon est également observé créant un fichier texte dans le répertoire `C:\travail\`. L'analyse ne permet pas de déterminer le contenu ou l'objectif de la commande encodée ni de ce fichier créé.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'une commande PowerShell encodée | `Le processus `powershell.exe (7560)` a été lancé avec les arguments : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA".` | observé |
| Création d'un fichier local | `Le processus `powershell.exe (8252)` a créé le fichier `C:\travail\malsight_t06.txt`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` | fichier |
| md5 | `93e6808250a5e84400feff270ba03042` | fichier |
| file_path | `C:\travail\malsight_t06.txt` | extraction |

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

- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) fournis pour bloquer ou alerter sur l'exécution de ces artefacts spécifiques. (Détection)
- Surveiller et alerter sur la création ou la modification du fichier 'C:\travail\malsight_t06.txt' pour détecter toute exfiltration ou manipulation de données. (Détection)
- Renforcer la surveillance des chemins de fichiers temporaires ou des répertoires de travail non standard (comme 'C:\travail\') pour détecter des écritures suspectes. (Durcissement)
- Effectuer une analyse forensique approfondie des systèmes ayant rencontré cet échantillon pour vérifier la présence des hachages et du chemin de fichier listés, même si aucune activité n'a été observée lors de l'analyse dynamique. (Remédiation)

## Incertitudes

- Le contenu exact de la commande PowerShell est encodé (UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA) et son exécution réelle ne peuvent être déterminées sans décodage.
- Le but et le contenu du fichier créé, `C:\travail\malsight_t06.txt`, ne sont pas connus.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059 (aucune valeur reconnaissable)
- Technique sans preuve vérifiable, rejetée : T1027.013 (aucune valeur reconnaissable)
