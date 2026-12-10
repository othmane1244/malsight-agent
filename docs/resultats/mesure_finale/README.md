# Mesure finale (pas 15) : validation, v1.0 et 2.0

**Date** : 2026-12-10 · **Une seule fois** (D4) : aucun réglage ne sera fait d'après ces chiffres.
Code : `v2.0-rc` (`82ed710`, température 0, graine 42) et `v1.0-soutenance` (`d52c755`, relancé le
même jour dans le même environnement, température 0.1 sans graine, tel qu'il était). Modèle
gemma4:e4b, Ollama 0.40.19.

## 1. Dataset public Splunk Attack Data, partie validation

121 journaux Sysmon de scénarios réels ([splunk/attack_data](https://github.com/splunk/attack_data),
arbre `6bb3c1b8aaf0`), mis de côté au découpage (graine 2026, 40 %) et jamais évalués avant.
Seules les **règles D7** sont évaluées (pas de LLM). `regles.py` est identique entre
`v1.0-soutenance` et `v2.0-rc` : **le résultat vaut pour les deux versions**. La v1.0 ne pouvait
pas le produire elle-même (adaptateur Sysmon ajouté en 1.5).

| Partie | Journaux évalués | VP | FP | FN | Précision | Rappel | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| développement (référence) | 178 / 185 | 11 | 103 | 3 | 9,6 % | 78,6 % | 0,171 |
| **validation** | 119 / 121 | **12** | **83** | **5** | **12,6 %** | **70,6 %** | **0,214** |

Par technique (validation) : rappel 100 % pour T1016, T1053.005, T1082, T1543.003 ; 50 % pour
T1547.001 ; 43 % pour T1059.001 (PowerShell, 4 ratés). Les faux positifs viennent surtout de
T1059.001 (22), T1082 (19) et T1543.003 (18).

**Lecture** : les règles retrouvent la plupart des techniques étiquetées, mais se déclenchent
sur beaucoup d'autres journaux. Une partie de ces « FP » peut être réelle sans être étiquetée
(un scénario Splunk n'étiquette que sa technique principale, alors que lancer PowerShell ou
`systeminfo` est fréquent dans tout scénario) : non vérifié journal par journal, donc compté
comme faux. Sur le labo, aux scénarios propres, les mêmes règles ont une précision de 100 %.

## 2. Labo, validation T13 à T16

4 techniques attendues (T1547.001, T1053.005, T1033, T1546.013) ; T1033 et T1546.013 ne sont
couvertes par aucune règle.

| Mode | Version | Liste officielle | Précision | Suggestions LLM : exactes / même famille / fausses |
| --- | --- | --- | --- | --- |
| `regles` | v1.0 | 2/4 | 100 % | — |
| `regles` | 2.0 | 2/4 | 100 % | — |
| `llm` | v1.0 | 0/4 (par construction, D10) | — | 2 / 0 / 3 |
| `llm` | 2.0 | 0/4 (par construction, D10) | — | **2 / 1 / 0** |
| `hybride` | v1.0 | 2/4 | 100 % | 0 / 0 / 2 |
| `hybride` | 2.0 | 2/4 | 100 % | 0 / 1 / 1 |

- **Liste officielle identique** dans les deux versions : 2/4, aucun faux positif.
- **Mode `llm`** : la 2.0 propose T1033 (Discovery, aucune règle ne la couvre) avec une preuve
  vérifiée, et aucune fausse suggestion ; la v1.0 en fait 3 (T1059, T1105, T1547).
- **Mode `hybride`** : bruit faible dans les deux versions (1 ou 2 suggestions fausses).
- Sur 4 échantillons, un écart d'une technique n'est pas significatif.
- Référence de novembre (v1.0, autre environnement) : `docs/resultats/validation/`.

## Incident

Le PC s'est éteint pendant la série v1.0 `hybride` (T13 et T14 faits) : cette série a été
relancée entière. La validation Splunk, déjà mesurée, n'a pas été relancée. Le fichier JSON de
la partie développement Splunk (non figée) a été régénéré : résultat identique (règles
déterministes).

## Fichiers

`splunk_validation.txt` / `.json` (détail par journal), `splunk_developpement.*`,
`labo_v1_<mode>/`, `labo_v2_<mode>/` (bilans et rapports par échantillon).
