# Rapport d'analyse : T07_decouverte_systeme.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` |
| MD5 | `83410fbb1e5852e13f895ac481f70758` |
| Type | unknown |
| Taille | 990 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon, un script PowerShell, a exécuté des outils système standards pour la collecte d'informations (discovery) et a écrit un fichier local. Les actions observées incluent l'exécution de `systeminfo.exe` et `hostname.exe` via `powershell.exe`, suivies de la création d'un fichier de texte dans le répertoire `C:\travail\`.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Collecte d'informations système (System Discovery) | `Exécution de "C:\Windows\system32\systeminfo.exe" et "C:\Windows\system32\HOSTNAME.EXE" par powershell.exe (3320).` | observé |
| Écriture de fichiers locaux | `Création du fichier `C:\travail\malsight_t07.txt` par powershell.exe (3320).` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `91379f80153cf471af84f022d11c9a6b683a02ed584a80d0bf3734b6bab1e5f7` | fichier |
| md5 | `83410fbb1e5852e13f895ac481f70758` | fichier |
| file_path | `C:\travail\malsight_t07.txt` | extraction |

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
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | discovery | medium | L'exécution de "C:\Windows\system32\systeminfo.exe" et "C:\Windows\system32\HOSTNAME.EXE" indique une tentative de collecte d'informations détaillées sur le système d'exploitation et l'architecture. |
| [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery | discovery | medium | L'exécution de "C:\Windows\system32\HOSTNAME.EXE" est associée à la découverte de systèmes potentiels sur le réseau. |

## Contre-mesures D3FEND

- Aucune (aucune technique ATT&CK retenue, ou cache D3FEND absent : `malsight download-d3fend`).

## Recommandations

- Mettre en place une surveillance renforcée des chemins de fichiers spécifiques, notamment le répertoire `C:\travail\`, pour détecter toute création ou modification de fichiers non autorisée. (Détection)
- Implémenter des listes noires (blacklisting) basées sur les hachages (SHA256 et MD5) des IOCs détectés pour bloquer l'exécution de fichiers malveillants connus. (Détection/Remédiation)
- Durcir les politiques de contrôle des comptes utilisateurs (UAC) et surveiller les activités de création de fichiers dans des répertoires utilisateur génériques comme `C:\travail\` pour prévenir le dépôt de charges utiles. (Durcissement)
- Activer et affiner la journalisation des événements de création de fichiers (FileCreate) via Sysmon pour obtenir une visibilité complète sur les opérations de l'échantillon. (Détection)

## Incertitudes

- L'intention derrière l'exécution des outils de découverte système (`systeminfo.exe`, `hostname.exe`) n'est pas déterminée (découverte légitime ou préparation à une attaque).
- Le contenu et le but de la création du fichier `C:\travail\malsight_t07.txt` ne sont pas connus.

## Affirmations rejetées par le vérificateur

- Preuve sans rapport avec la technique, rejetée : T1592.001 (technique d'avant la compromission, non observable dans le labo)
