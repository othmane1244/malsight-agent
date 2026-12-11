# Rapport d'analyse : T06_powershell_encode.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` |
| MD5 | `93e6808250a5e84400feff270ba03042` |
| Type | unknown |
| Taille | 1199 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T06_powershell_encode.ps1`) qui exécute une commande encodée via `powershell.exe`. Après cette exécution, il est observé qu'un fichier texte est créé dans le répertoire `C:\travail\`. L'analyse se concentre sur l'utilisation de l'encodage pour masquer l'intention de la commande et la création d'un artefact local.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'une commande PowerShell encodée | `powershell.exe (7560) a été exécuté avec l'argument -EncodedCommand, utilisant la chaîne : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA"` | observé |
| Création d'un fichier local | `Un fichier nommé `C:\travail\malsight_t06.txt` a été créé par le processus powershell.exe (8252).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` | fichier |
| md5 | `93e6808250a5e84400feff270ba03042` | fichier |
| file_path | `C:\travail\malsight_t06.txt` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `-EncodedCommand` | execution | dynamic_process | processus : "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0A |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1027.013](https://attack.mitre.org/techniques/T1027/013/) | Encrypted/Encoded File | stealth | medium | L'utilisation de l'argument -EncodedCommand dans powershell.exe pour obfuscater le contenu de la commande. |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | execution | medium | L'utilisation de powershell.exe pour l'exécution de commandes. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) pour identifier l'échantillon lors de futures exécutions (Détection).
- Surveiller la création ou l'accès au chemin de fichier spécifique : C:\travail\malsight_t06.txt (Détection).
- Effectuer une analyse comportementale approfondie de l'échantillon dans un environnement isolé pour déterminer sa fonction réelle, car aucune technique ATT&CK n'a été retenue (Remédiation/Analyse).
- Mettre à jour régulièrement les signatures et les bases de données de hachage pour détecter les menaces connues (Durcissement).

## Incertitudes

- Le contenu exact de la commande encodée (UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA) est inconnu sans décodage.
- Le but de la création du fichier `C:\travail\malsight_t06.txt` n'est pas déterminé par les données fournies.

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059 (aucune valeur reconnaissable)
