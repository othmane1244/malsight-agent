# Rapport d'analyse : T11_temoin_negatif.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258` |
| MD5 | `9d45396a8fdc603d82da39de93d48f97` |
| Type | unknown |
| Taille | 1116 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T11_temoin_negatif.ps1`). L'analyse dynamique a révélé une seule activité : l'écriture d'un fichier local. Aucune activité réseau, appel d'API sensible, ou modification de registre n'a été observée. Le script écrit un fichier nommé `journal_t11.txt` dans le répertoire `C:\travail`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Écriture d'un fichier local | `C:\travail\journal_t11.txt` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258` | fichier |
| md5 | `9d45396a8fdc603d82da39de93d48f97` | fichier |
| file_path | `C:\travail\journal_t11.txt` | extraction |

## API sensibles

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Spearphishing Attachment | initial-access | low | L'écriture d'un fichier local (C:\travail\journal_t11.txt) est une forme de manipulation de données qui pourrait être associée à la création de fichiers de support ou de journalisation. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance de type HIDS (Host Intrusion Detection System) pour détecter la création ou la modification de fichiers dans le chemin `C:\travail\journal_t11.txt`.
- Intégrer les hachages SHA256 (`412fabad6e7a7f182f34e56502ddd3c4adaef3f8d69333338b2502e600094258`) et MD5 (`9d45396a8fdc603d82da39de93d48f97`) dans les systèmes de détection d'intrusion (IDS/EDR) pour bloquer l'exécution de ces fichiers.
- Surveiller les activités d'écriture de fichiers dans les répertoires utilisateur non standard (comme `C:\travail\`) pour détecter des comportements d'exfiltration ou de journalisation inhabituels.

## Incertitudes

- Aucune activité réseau n'a été observée. Toute communication réseau est considérée comme une tentative non confirmée.
- L'absence d'appels d'API sensibles ou de modifications de registre ne permet pas d'exclure des comportements plus complexes ou des mécanismes d'évasion.
