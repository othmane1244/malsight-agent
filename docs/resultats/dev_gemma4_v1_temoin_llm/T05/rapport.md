# Rapport d'analyse : T05_registre.ps1

| Champ | Valeur |
| --- | --- |
| SHA-256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` |
| MD5 | `abd04bcc990942fbf87ef91ba187bc1e` |
| Type | unknown |
| Taille | 1058 octets |

> Rapport généré par MalSight Agent. **À valider par un analyste avant diffusion.**

## Résumé

L'échantillon est un script PowerShell (`T05_registre.ps1`) qui exécute des modifications de registre dans le profil utilisateur actuel (HKCU). Ces modifications consistent à créer et écrire des valeurs sous la clé `MalsightTest`. Aucune activité réseau n'a été observée. Les autres modifications de registre et l'écriture de fichiers sont attribuées à des processus système (svchost.exe) et ne représentent pas le comportement primaire de l'échantillon.

## Comportements

| Comportement | Preuve | Statut |
| --- | --- | --- |
| Modification du registre dans le profil utilisateur (HKCU) | `Création et écriture de clés sous `HKCU\Software\MalsightTest` et `HKCU\Software\MalsightTest\Config`.` | observé |

## Indicateurs de compromission (IOC)

| Type | Valeur | Source |
| --- | --- | --- |
| sha256 | `5bd166c11137cafde8f578e7a72d88f0632df4a1bf3a368bef4e1e96e5dd4b7e` | fichier |
| md5 | `abd04bcc990942fbf87ef91ba187bc1e` | fichier |
| registry_key | `HKCU\Software\MalsightTest` | extraction |
| registry_key | `HKCU\Software\MalsightTest\Config` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\Setting` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\appType` | extraction |
| registry_key | `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power\wnsId` | extraction |
| registry_key | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{A0A2225E-7E5D-4CAE-B899-09B3E96B259D}\DynamicInfo` | extraction |
| file_path | `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal` | extraction |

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

- Surveiller les modifications des clés de registre spécifiques aux notifications Windows (ex: `HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\Windows.SystemToast.Power`) pour détecter toute altération non sollicitée.
- Mettre en place une surveillance des écritures dans les chemins de cache de tâches planifiées (ex: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\*`) pour détecter l'ajout ou la modification de tâches par des processus non système.
- Surveiller les accès et les modifications des fichiers de base de données de notifications (ex: `C:\Users\WDAGUtilityAccount\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db-wal`) pour identifier des processus accédant à ces fichiers en dehors des services système connus.
- Surveiller les tentatives d'écriture de clés de registre dans des chemins de test ou de configuration non standards (ex: `HKCU\Software\MalsightTest`) pour détecter des tentatives de persistance ou de test de l'environnement.

## Incertitudes

- L'intention des clés de registre créées (`MalsightTest`) n'est pas claire et pourrait être une simple activité de test ou de configuration légitime, car elles ne correspondent pas à des chemins de registre standard de Windows.

## Affirmations rejetées par le vérificateur

- Suggestion couverte par une règle D7 qui ne s'est pas déclenchée, rejetée : T1547.001
