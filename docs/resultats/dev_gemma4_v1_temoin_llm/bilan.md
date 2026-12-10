| Échantillon | ATT&CK attendues | ATT&CK trouvées | Vraies (strict) | Vraies (tolérant) | FP strict | FP tolérant | Ratées (strict) | IOC trouvés / attendus | Suggestions LLM (vraies / total) | Comportements observés / inférés | Rejets | Temps (s) | JSON valide |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | T1547.001 | — | 0 | 0 | — | — | T1547.001 | 3/3 | 1 / 2 (T1547.001, T1592) | 3 / 0 | 0 | 42.9 | oui |
| T02 | T1053.005 | — | 0 | 0 | — | — | T1053.005 | 2/2 | 1 / 1 (T1053.005) | 2 / 0 | 2 | 46.1 | oui |
| T03 | T1543.003 | — | 0 | 0 | — | — | T1543.003 | 1/1 | 1 / 1 (T1543.003) | 1 / 0 | 2 | 47.4 | oui |
| T04 | T1037.001 | — | 0 | 0 | — | — | T1037.001 | 1/1 | 0 / 0 | 2 / 0 | 2 | 50.0 | oui |
| T05 | T1112 | — | 0 | 0 | — | — | T1112 | 1/1 | 0 / 0 | 1 / 0 | 1 | 56.6 | oui |
| T06 | T1059.001 | — | 0 | 0 | — | — | T1059.001 | 1/1 | 0 / 1 (T1105) | 1 / 1 | 2 | 53.3 | oui |
| T07 | T1082 | — | 0 | 0 | — | — | T1082 | 1/1 | 1 / 2 (T1082, T1070.004) | 2 / 0 | 0 | 45.0 | oui |
| T08 | T1016 | — | 0 | 0 | — | — | T1016 | 1/1 | 0 / 2 (T1542, T1105) | 3 / 0 | 1 | 56.0 | oui |
| T09 | T1560 | — | 0 | 0 | — | — | T1560 | 1/1 | 0 / 2 (T1074, T1560.001) | 3 / 0 | 0 | 47.2 | oui |
| T10 | T1105 | — | 0 | 0 | — | — | T1105 | 1/1 | 0 / 1 (T1071.001) | 2 / 0 | 5 | 53.2 | oui |
| T11 | — | — | 0 | 0 | — | — | — | 1/1 | 0 / 1 (T1074) | 1 / 0 | 0 | 42.3 | oui |
| T12 | T1082, T1547.001 | — | 0 | 0 | — | — | T1082, T1547.001 | 3/3 | 2 / 3 (T1082, T1547.001, T1071.001) | 4 / 0 | 0 | 49.3 | oui |
| **Total** | 12 |  | **0/12** | **0/12** | 0 | 0 | 12 | 17/17 | 6 / 16 | 25 / 1 | 15 | 589.3 | 12/12 |

Notation ATT&CK (D9) : **strict** = (sous-)technique exacte ; **tolérant** = la technique parente d'une technique attendue compte aussi. Toute technique en trop est un faux positif (FP).

| Score | Vraies | FP | Précision | Rappel |
| --- | --- | --- | --- | --- |
| strict | 0/12 | 0 | — | 0% |
| tolérant | 0/12 | 0 | — | 0% |
