# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, exécuté via PowerShell, effectue une série d'actions de préparation de données. Il crée un répertoire local, y place plusieurs fichiers de type texte, puis archive l'ensemble de ces fichiers dans un seul fichier ZIP. L'activité observée est limitée au système de fichiers et ne révèle aucune tentative de communication réseau, d'écriture de registre ou d'utilisation d'API sensibles. L'objectif apparent est la collecte et le regroupement de données pour un transfert ultérieur.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création d'un répertoire de collecte de données. | `C:\travail\collecte` | observé |
| Collecte et placement de fichiers de données simulés. | `C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Compression et archivage des fichiers collectés. | `C:\travail\collecte.zip` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` | fichier |
| md5 | `6024d633dd165c894da09e563f5f7da5` | fichier |
| file_path | `C:\travail\collecte` | extraction |
| file_path | `C:\travail\collecte.zip` | extraction |
| file_path | `C:\travail\collecte\` | extraction |
| file_path | `C:\travail\collecte\document1.txt` | extraction |
| file_path | `C:\travail\collecte\document2.txt` | extraction |
| file_path | `C:\travail\collecte\document3.txt` | extraction |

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
| [T1027.015](https://attack.mitre.org/techniques/T1027/015/) | Compression | stealth | medium | Création du fichier C:\travail\collecte.zip |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive via Utility | collection | medium | Création du fichier C:\travail\collecte.zip |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance des chemins de fichiers spécifiques (ex: C:\travail\collecte) pour détecter la création ou la modification de fichiers, ce qui est une activité observée (IOCs : C:\travail\collecte, C:\travail\collecte\document1.txt, etc.).
- Implémenter des règles de détection basées sur les hachages (SHA256 et MD5) fournis pour bloquer l'exécution de l'échantillon ou de tout fichier correspondant (IOCs : sha256: 14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd, md5: 6024d633dd165c894da09e563f5f7da5).
- Surveiller les tentatives de création d'archives compressées (ex:.zip) dans les répertoires de travail, car cela est un comportement observé (IOC : C:\travail\collecte.zip).

## Incertitudes

- L'intention finale de l'échantillon (exfiltration) est déduite de l'activité de collecte et d'archivage, mais l'action d'exfiltration elle-même n'est pas observée.
- Le mécanisme exact de la compression (utilisation d'une cmdlet PowerShell native ou d'un utilitaire externe) n'est pas précisé par les données fournies.
- Le contenu des fichiers collectés (document1.txt, etc.) est inconnu et pourrait être des données sensibles.
