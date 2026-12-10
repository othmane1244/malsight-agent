# Vidéo de démo de MalSight Agent (environ 4 min 30)

Scénario qu'un spectateur suit d'un bout à l'autre : un fichier suspect arrive, il est observé dans
le labo isolé, MalSight lit les journaux, produit un rapport vérifié, et le tableau de bord montre
que la méthode tient sur des données jamais vues. Le texte exact de la voix off est dans
[`narration.json`](narration.json) ; il sert aussi de sous-titres.

**Message répété au début et à la fin** : *les outils classent, l'IA explique, le vérificateur
exige des preuves ; l'analyste décide.*

## Scénario

| # | Scène | À l'écran | Ce que le spectateur doit retenir |
| --- | --- | --- | --- |
| 1 | Titre | diapositive | un assistant défensif, local, qui exige des preuves |
| 2 | Le problème | `procmon.csv` défile, puis son nombre de lignes (plus de 370 000) | trop d'événements pour un humain ; une IA seule peut inventer |
| 3 | Le principe | diapositive : outils, règles, IA locale, vérificateur, analyste | chacun son rôle |
| 4 | L'échantillon | le script T12, gestes surlignés | un script **bénin** qui imite 3 gestes de malware |
| 5 | Le labo | `lancer-analyse.ps1 -Echantillon T12` : Windows Sandbox sans réseau (accéléré) | l'exécution est isolée ; MalSight n'exécute jamais rien |
| 6 | Vérification | `malsight comparer` | 3 IOC sur 3 retrouvés ; DNS vu par Sysmon seul |
| 7 | Extraction | `malsight extract` | fusion des sources, arbre de l'échantillon, bruit filtré |
| 8 | Analyse | `malsight analyze` (attente accélérée) | LLM local, aucune donnée ne quitte la machine |
| 9 | Le fichier | `rapport.md` brut | un rapport à valider avant diffusion |
| 10 | Le rapport | rapport rendu ; chaque section s'allume quand la voix en parle | liste officielle par les règles, rédaction par l'IA, rejets du vérificateur |
| 11 | La preuve | l'événement Sysmon d'origine de la clé `Run` | chaque affirmation remonte à un événement réel |
| 12 | Export | `iocs.stix.json`, motif de domaine surligné | prêt pour un SIEM |
| 13 | Évaluation | tableau de bord, page Évaluation | 0 fausse technique officielle ; 10/12 et 2/4 |
| 14 | Données publiques | tableau de bord, page Dataset | 71 % de rappel sur 119 journaux jamais vus |
| 15 | Anti-injection | tableau de bord, page Anti-injection | 6 variantes, 6 rapports conformes |
| 16 | Limites | diapositive | 8 techniques couvertes ; suggestions à valider ; l'analyste décide |

## Refaire la vidéo

Tout est automatique ; les commandes montrées sont réellement exécutées (seule la frappe est
simulée, à vitesse régulière).

Prérequis : Ollama avec `gemma4:e4b`, Miniconda avec OpenCV et Pillow (capture et montage, sans
FFmpeg), Windows Terminal, Edge, `C:\labo\resultats` vide, et le tableau de bord servi en local :

```powershell
malsight tableau docs\tableau
python -m http.server 8765 --bind 127.0.0.1 --directory docs\tableau
```

1. **Voix off** (synthèse vocale de Windows, une piste par scène) :
   ```powershell
   .\docs\demo-video\voix.ps1 -Sortie ..\video-demo\voix
   ```
2. **Tournage** (environ 10 min ; ne pas toucher au clavier ni à la souris). La scène 5 lance T12
   dans la Windows Sandbox sans réseau : accord explicite requis (D3).
   ```powershell
   wt -F powershell -NoExit -NoProfile -ExecutionPolicy Bypass -File docs\demo-video\tournage.ps1
   ```
   Prise d'essai sans sandbox : ajouter `-SansLabo` (collecte archivée de T12), et
   `-Scenes 01-titre,03-concept` pour ne tourner que certaines scènes.
3. **Montage** (accélérations, sous-titres, fondus, voix) :
   ```powershell
   & $env:USERPROFILE\miniconda3\python.exe docs\demo-video\montage.py ..\video-demo
   ```
   Résultat : `..\video-demo\malsight-demo.mp4` (hors du dépôt : aucune vidéo dans git).

| Fichier | Rôle |
| --- | --- |
| `narration.json` | texte des sous-titres et texte prononcé (orthographe adaptée à la synthèse vocale) |
| `voix.ps1` | génère les pistes de voix et leur durée |
| `diapos/` | diapositives titre, principe et limites (animations lancées par la touche Entrée) |
| `vues.py` | pages de lecture des fichiers réels (script, rapport, événement Sysmon, STIX), contenu échappé |
| `capture.py` | enregistre l'écran à cadence fixe, une scène à la fois |
| `tournage.ps1` | joue et enregistre les 16 scènes |
| `montage.py` | assemble les prises : vitesse, arrêt sur image, sous-titres, fondus, piste de voix |
| `assembler-son.ps1` | ajoute la voix à la vidéo avec le composeur intégré à Windows (H.264 + AAC) |

## Présenter en direct plutôt qu'en vidéo

Suivre le même scénario, sans la scène 5 (sandbox trop longue en direct) : montrer la collecte
déjà faite et lancer `malsight analyze` dès le début, pendant les scènes 2 à 4. Plan B si Ollama est
lent : `--no-llm`, voir [`../demo.md`](../demo.md).
