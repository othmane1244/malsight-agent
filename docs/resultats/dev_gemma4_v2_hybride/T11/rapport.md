# Rapport d'analyse : T11_temoin_negatif.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258` |
| MD5 | `9d45396a8fdc603d82da39de93d48f97` |
| Type | unknown |
| Taille | 1116 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`.ps1`) qui exécute une seule action observable : la création et l'écriture dans un fichier local. Aucune activité réseau, appel d'API sensible, ou modification de registre n'a été observée. L'activité est limitée à l'écriture de données dans un fichier de journal.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Écriture de données dans un fichier local | `C:\travail\journal_t11.txt` | observé |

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

- Détection basée sur les hachages : Mettre en place des règles de détection (YARA/Sigma) pour identifier les hachages SHA256 et MD5 spécifiques associés à cet échantillon. Preuves : SHA256 '412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258', MD5 '9d45396a8fdc603d82da39de93d48f97'.
- Surveillance des chemins de fichiers : Configurer des alertes de surveillance (Sysmon/EDR) pour détecter la création ou la modification du fichier 'C:\travail\journal_t11.txt'. Preuve : 'C:\travail\journal_t11.txt'.
- Durcissement du répertoire : Appliquer des politiques de contrôle d'accès strictes (ACL) sur le répertoire 'C:\travail\' pour limiter la création de fichiers non autorisés ou inattendus par les utilisateurs standards.
- Surveillance générale : Maintenir une surveillance accrue des activités de création de fichiers dans les répertoires de travail ou temporaires (ex: C:\travail\), car l'échantillon est associé à un fichier de ce type.

## Incertitudes

- Aucune activité réseau n'a été observée, ce qui ne permet pas d'exclure des communications réseau potentielles.
- L'absence d'appels d'API ou de modifications de registre ne permet pas de déterminer si des mécanismes de persistance ou d'escalade des privilèges ont été utilisés.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1071.001 (preuve de type file, attendu api, domain, ip, process)
