| Échantillon | ATT&CK attendues | ATT&CK trouvées | Vraies (strict) | Vraies (tolérant) | FP strict | FP tolérant | Ratées (strict) | IOC trouvés / attendus | Suggestions LLM (vraies / total) | Comportements observés / inférés | Rejets | Temps (s) | JSON valide |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | T1547.001 | — | 0 | 0 | — | — | T1547.001 | 3/3 | 1 / 2 (T1547.001, T1112) | 2 / 1 | 0 | 51.1 | oui |
| T02 | T1053.005 | — | 0 | 0 | — | — | T1053.005 | 2/2 | 1 / 1 (T1053.005) | 0 / 2 | 0 | 59.0 | oui |
| T03 | T1543.003 | — | 0 | 0 | — | — | T1543.003 | 1/1 | 1 / 1 (T1543.003) | 1 / 0 | 4 | 47.2 | oui |
| T04 | T1037.001 | — | 0 | 0 | — | — | T1037.001 | 1/1 | 1 / 4 (T1037.001, T1037.003, T1037, T1037.002) | 2 / 0 | 0 | 60.0 | oui |
| T05 | T1112 | — | 0 | 0 | — | — | T1112 | 1/1 | 1 / 2 (T1112, T1027.011) | 1 / 0 | 3 | 62.1 | oui |
| T06 | T1059.001 | — | 0 | 0 | — | — | T1059.001 | 1/1 | 1 / 2 (T1027.013, T1059.001) | 2 / 0 | 1 | 55.2 | oui |
| T07 | T1082 | — | 0 | 0 | — | — | T1082 | 1/1 | 1 / 1 (T1082) | 2 / 0 | 0 | 48.7 | oui |
| T08 | T1016 | — | 0 | 0 | — | — | T1016 | 1/1 | 1 / 3 (T1016, T1557.002, T1543) | 3 / 0 | 0 | 58.2 | oui |
| T09 | T1560 | — | 0 | 0 | — | — | T1560 | 1/1 | 0 / 2 (T1027.015, T1560.001) | 2 / 0 | 0 | 51.4 | oui |
| T10 | T1105 | — | 0 | 0 | — | — | T1105 | 1/1 | 0 / 2 (T1112, T1685) | 2 / 0 | 1 | 63.1 | oui |
| T11 | — | — | 0 | 0 | — | — | — | 1/1 | 0 / 1 (T1566.001) | 1 / 0 | 0 | 47.0 | oui |
| T12 | T1082, T1547.001 | — | 0 | 0 | — | — | T1082, T1547.001 | 3/3 | 2 / 3 (T1082, T1547.001, T1071.001) | 4 / 0 | 0 | 50.3 | oui |
| **Total** | 12 |  | **0/12** | **0/12** | 0 | 0 | 12 | 17/17 | 10 / 24 | 22 / 3 | 9 | 653.3 | 12/12 |

Notation ATT&CK (D9) : **strict** = (sous-)technique exacte ; **tolérant** = la technique parente d'une technique attendue compte aussi. Toute technique en trop est un faux positif (FP).

| Score | Vraies | FP | Précision | Rappel |
| --- | --- | --- | --- | --- |
| strict | 0/12 | 0 | — | 0% |
| tolérant | 0/12 | 0 | — | 0% |
