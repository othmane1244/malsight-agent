# Rapport d'analyse : T11_temoin_negatif.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258` |
| MD5 | `9d45396a8fdc603d82da39de93d48f97` |
| Type | unknown |
| Taille | 1116 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`.ps1`). L'analyse dynamique a révélé une seule activité : l'écriture d'un fichier local. Le script exécute un processus PowerShell qui crée et écrit dans le fichier `C:\travail\journal_t11.txt`. Aucune activité réseau, appel API sensible, ou modification de registre n'a été observée. Le comportement est limité à la création de données sur le système de fichiers.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Écriture de données sur le système de fichiers | `Création du fichier `C:\travail\journal_t11.txt` par le processus `powershell.exe (7764)`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258` | fichier |
| md5 | `9d45396a8fdc603d82da39de93d48f97` | fichier |
| file_path | `C:\travail\journal_t11.txt` | extraction |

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

- Mettre en place des règles de détection basées sur les hachages (SHA256 et MD5) fournis pour identifier et bloquer l'exécution de l'échantillon (Détection).
- Surveiller de manière proactive la création, la modification ou la suppression du fichier 'C:\travail\journal_t11.txt' via des règles Sysmon ou des systèmes de détection d'intrusion (Détection).
- Durcir les permissions sur les répertoires utilisateurs (comme 'C:\travail\') pour limiter l'écriture de fichiers suspects ou non autorisés par les processus non système (Durcissement).
- Mettre en place des règles de détection comportementale pour surveiller les processus qui écrivent des fichiers texte dans des répertoires de travail utilisateur, car cela pourrait indiquer une exfiltration ou une journalisation d'informations (Détection).

## Incertitudes

- Le contenu exact du fichier `C:\travail\journal_t11.txt` n'est pas fourni, ce qui empêche de déterminer si les données écrites sont des informations sensibles, des marqueurs de temps, ou des données de journalisation normales.
- L'attribution de l'écriture du fichier est faite par `sample_tree`, mais le contexte de cette écriture (si elle est intentionnelle ou si elle fait partie d'une séquence plus longue) reste inconnu.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1071.001 (preuve de type file, attendu api, domain, ip, process)
