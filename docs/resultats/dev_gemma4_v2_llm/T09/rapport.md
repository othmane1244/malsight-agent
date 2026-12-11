# Rapport d'analyse : T09_archivage.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd` |
| MD5 | `6024d633dd165c894da09e563f5f7da5` |
| Type | unknown |
| Taille | 1270 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, exécuté via PowerShell, effectue des opérations de manipulation de fichiers et de répertoire. Il crée un répertoire de travail, y écrit plusieurs fichiers texte distincts, puis archive l'intégralité de ce contenu dans un fichier ZIP. L'activité observée est limitée au système de fichiers local et ne révèle aucune activité réseau ou de modification de registre.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Création et remplissage d'un répertoire de collecte de données | `Création du répertoire : C:\travail\collecte. ; Écriture de fichiers : C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, C:\travail\collecte\document3.txt` | observé |
| Archivage et compression de données collectées | `Création du fichier compressé : C:\travail\collecte.zip` | observé |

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

| API | Catégorie | Source | Preuve |
| --- | --- | --- | --- |
| `Compress-Archive` | collecte | static_string | code : Compress-Archive -Path (Join-Path $Dossier '*') -DestinationPath $Archive -Force |

## Techniques MITRE ATT&CK

| ID | Technique | Tactique | Source | Confiance | Preuve |
| --- | --- | --- | --- | --- | --- |

## Suggestions à valider par l'analyste

Techniques proposées par le modèle de langage, **non retenues dans la liste officielle** (D10 :
les outils classent, le LLM explique). Chacune cite une preuve retrouvée dans le dossier de cas,
mais sa pertinence reste à valider.

| ID | Technique | Tactique | Confiance | Preuve |
| --- | --- | --- | --- | --- |
| [T1027.015](https://attack.mitre.org/techniques/T1027/015/) | Compression | stealth | medium | C:\travail\collecte.zip |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive via Utility | collection | medium | C:\travail\collecte.zip |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance de l'intégrité des fichiers (FIM) pour les chemins spécifiques identifiés : C:\travail\collecte, C:\travail\collecte\document1.txt, C:\travail\collecte\document2.txt, et C:\travail\collecte\document3.txt. (Surveillance générale)
- Surveiller les tentatives de création de fichiers compressés (.zip) dans des répertoires de travail non standard (ex: C:\travail\collecte.zip). (Surveillance générale)
- Intégrer les hachages SHA256 (14a0a901790ea75816c93424419e51c61fad1628514a82f916d590baa33d0abd) et MD5 (6024d633dd165c894da09e563f5f7da5) dans les listes de blocage des systèmes de sécurité de l'endpoint (EDR/AV). (Surveillance générale)
- Surveiller les opérations de copie ou de création de répertoires nommés 'collecte' dans le chemin racine 'C:\travail\', car cela pourrait indiquer une phase de rassemblement de données. (Surveillance générale)

## Incertitudes

- Le contenu exact et la source des données écrites dans les fichiers document1.txt, document2.txt et document3.txt ne sont pas connus.
- Le mécanisme précis utilisé par PowerShell pour créer l'archive ZIP (cmdlet intégré ou autre) n'est pas détaillé.
