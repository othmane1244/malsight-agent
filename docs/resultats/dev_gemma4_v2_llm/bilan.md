| Échantillon | ATT&CK attendues | ATT&CK trouvées | Vraies (strict) | Vraies (tolérant) | FP strict | FP tolérant | Ratées (strict) | IOC trouvés / attendus | Suggestions LLM (vraies / total) | Comportements observés / inférés | Rejets | Temps (s) | JSON valide |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | T1547.001 | — | 0 | 0 | — | — | T1547.001 | 3/3 | 1 / 3 (T1547.001, T1112, T1071.001) | 3 / 0 | 0 | 64.7 | oui |
| T02 | T1053.005 | — | 0 | 0 | — | — | T1053.005 | 2/2 | 0 / 2 (T1053, T1105) | 2 / 0 | 3 | 56.9 | oui |
| T03 | T1543.003 | — | 0 | 0 | — | — | T1543.003 | 1/1 | 1 / 1 (T1543.003) | 1 / 0 | 0 | 49.6 | oui |
| T04 | T1037.001 | — | 0 | 0 | — | — | T1037.001 | 1/1 | 1 / 3 (T1037.001, T1037, T1485) | 2 / 0 | 0 | 53.2 | oui |
| T05 | T1112 | — | 0 | 0 | — | — | T1112 | 1/1 | 0 / 0 | 4 / 0 | 0 | 67.9 | oui |
| T06 | T1059.001 | — | 0 | 0 | — | — | T1059.001 | 1/1 | 0 / 0 | 0 / 2 | 3 | 53.6 | oui |
| T07 | T1082 | — | 0 | 0 | — | — | T1082 | 1/1 | 1 / 2 (T1082, T1018) | 2 / 0 | 1 | 53.0 | oui |
| T08 | T1016 | — | 0 | 0 | — | — | T1016 | 1/1 | 1 / 3 (T1016, T1557.002, T1547.012) | 3 / 0 | 0 | 58.1 | oui |
| T09 | T1560 | — | 0 | 0 | — | — | T1560 | 1/1 | 0 / 1 (T1027.015) | 3 / 0 | 1 | 53.6 | oui |
| T10 | T1105 | — | 0 | 0 | — | — | T1105 | 1/1 | 0 / 1 (T1112) | 2 / 0 | 1 | 68.5 | oui |
| T11 | — | — | 0 | 0 | — | — | — | 1/1 | 0 / 1 (T1030) | 1 / 0 | 0 | 48.2 | oui |
| T12 | T1082, T1547.001 | — | 0 | 0 | — | — | T1082, T1547.001 | 3/3 | 2 / 2 (T1082, T1547.001) | 4 / 0 | 0 | 56.3 | oui |
| **Total** | 12 |  | **0/12** | **0/12** | 0 | 0 | 12 | 17/17 | 7 / 19 | 27 / 2 | 9 | 683.6 | 12/12 |

Notation ATT&CK (D9) : **strict** = (sous-)technique exacte ; **tolérant** = la technique parente d'une technique attendue compte aussi. Toute technique en trop est un faux positif (FP).

| Score | Vraies | FP | Précision | Rappel |
| --- | --- | --- | --- | --- |
| strict | 0/12 | 0 | — | 0% |
| tolérant | 0/12 | 0 | — | 0% |
