| Échantillon | ATT&CK attendues | ATT&CK trouvées | Vraies (strict) | Vraies (tolérant) | FP strict | FP tolérant | Ratées (strict) | IOC trouvés / attendus | Suggestions LLM (vraies / total) | Comportements observés / inférés | Rejets | Temps (s) | JSON valide |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T13 | T1547.001 | — | 0 | 0 | — | — | T1547.001 | 1/1 | 1 / 1 (T1547.001) | 1 / 0 | 0 | 56.2 | oui |
| T14 | T1053.005 | — | 0 | 0 | — | — | T1053.005 | 2/2 | 0 / 1 (T1053) | 4 / 0 | 4 | 60.2 | oui |
| T15 | T1033 | — | 0 | 0 | — | — | T1033 | 1/1 | 1 / 1 (T1033) | 3 / 0 | 0 | 54.9 | oui |
| T16 | T1546.013 | — | 0 | 0 | — | — | T1546.013 | 1/1 | 0 / 0 | 2 / 0 | 1 | 57.3 | oui |
| **Total** | 4 |  | **0/4** | **0/4** | 0 | 0 | 4 | 5/5 | 2 / 3 | 10 / 0 | 5 | 228.6 | 4/4 |

Notation ATT&CK (D9) : **strict** = (sous-)technique exacte ; **tolérant** = la technique parente d'une technique attendue compte aussi. Toute technique en trop est un faux positif (FP).

| Score | Vraies | FP | Précision | Rappel |
| --- | --- | --- | --- | --- |
| strict | 0/4 | 0 | — | 0% |
| tolérant | 0/4 | 0 | — | 0% |
