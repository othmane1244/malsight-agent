# Rapport d'analyse : T06_powershell_encode.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219` |
| MD5 | `93e6808250a5e84400feff270ba03042` |
| Type | unknown |
| Taille | 1199 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon exécute une commande PowerShell encodée, ce qui est une méthode d'exécution de scripts courante. Suite à cette exécution, l'échantillon crée un fichier texte dans le répertoire `C:\travail\`. L'utilisation de l'encodage PowerShell et la création de fichiers sont les comportements principaux observés.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Exécution d'une commande PowerShell encodée | `procmon, sysmon` | inféré |
| Création d'un fichier texte | `procmon, sysmon` | inféré |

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

- Mettre en place une surveillance des hachages de fichiers (SHA256 et MD5) pour détecter la présence de l'échantillon avec les valeurs suivantes : 218f8c080741fa2a5999144e4e0e8006ad9cc8f5c069babcc5275c3efcf04219 et 93e6808250a5e84400feff270ba03042.
- Surveiller l'écriture ou la présence du fichier spécifique à l'emplacement C:\travail\malsight_t06.txt pour détecter toute activité anormale dans ce répertoire.
- Renforcer la surveillance des opérations de création de fichiers dans des répertoires utilisateurs non standard (comme C:\travail) pour détecter des écritures de données suspectes.

## Incertitudes

- Le contenu exact de la commande PowerShell encodée (`UwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALQBQAGEAdABoACAAJwBDADoAXAB0AHIAYQB2AGEAaQBsAFwAbQBhAGwAcwBpAGcAaAB0AF8AdAAwADYALgB0AHgAdAAnACAALQBWAGEAbAB1AGUAIAAnAE0AYQBsAFMAaQBnAGgAdAAgAFQAMAA2ACcA`) est inconnu sans décodage.
- Le but de la création du fichier `C:\travail\malsight_t06.txt` n'est pas déterminé par les données fournies.
- Preuve non retrouvée dans le dossier de cas (procmon, sysmon) : « Exécution d'une commande PowerShell encodée »
- Preuve non retrouvée dans le dossier de cas (procmon, sysmon) : « Création d'un fichier texte »

## Affirmations rejetées par le vérificateur

- Technique sans preuve vérifiable, rejetée : T1059.001 (aucune valeur reconnaissable)
- Technique sans preuve vérifiable, rejetée : T1027.013 (aucune valeur reconnaissable)
- Technique sans preuve vérifiable, rejetée : T1027 (aucune valeur reconnaissable)
