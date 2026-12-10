# Rapport d'analyse : T06_powershell_encode.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` |
| MD5 | `93e6808250a5e84400feff270ba03042` |
| Type | unknown |
| Taille | 1199 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon exécute une commande PowerShell encodée, ce qui est suivi de la création d'un fichier texte dans le répertoire C:\travail\. L'activité est limitée à l'exécution de processus et à la manipulation de fichiers locaux.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'une commande PowerShell encodée | `powershell.exe (7560) exécuté avec l'argument -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA` | inféré |
| Création d'un fichier texte dans le répertoire de travail | `C:\travail\malsight_t06.txt` | observé |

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

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | medium | C:\travail\malsight_t06.txt |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance des hachages (SHA256 et MD5) pour détecter la présence de l'échantillon ou de ses dérivés sur le système. (Détection)
- Surveiller la création ou la modification de fichiers dans le chemin spécifique `C:\travail\` pour détecter l'activité liée au fichier `malsight_t06.txt`. (Détection)
- Renforcer la surveillance des opérations de fichiers système (File Integrity Monitoring - FIM) pour détecter toute activité anormale dans les répertoires de travail utilisateur.

## Incertitudes

- Preuve non retrouvée dans le dossier de cas (powershell.exe (7560) exécuté avec l'argument -EncodedCommand UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA) : « Exécution d'une commande PowerShell encodée »

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059.001 (aucune valeur reconnaissable)
- Technique sans preuve vérifiable, rejetée : T1027.001 (aucune valeur reconnaissable)
