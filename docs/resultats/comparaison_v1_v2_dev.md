# v1.0 et 2.0 : jeu de développement T01 à T12

**Modèle : gemma4:e4b** (Ollama 0.40.19, contexte 8192). Séries du tag `v2.0-rc` : température 0,
graine 42 (`d24af2d`), reproductibles ; séries précédentes : température 0.1, sans graine.
Validation non mesurée (D4). Notation des suggestions : « même famille » = parente ou sœur d'une
technique attendue (D9 tolérant).

## Conclusion

1. **Liste officielle inchangée** : `hybride` 10/12, précision 100 %, dans toutes les séries.
2. **Les fausses suggestions viennent de l'environnement, pas de la 2.0** : le code v1.0
   (tag `v1.0-soutenance`) relancé aujourd'hui en fait autant que la 2.0 (12 contre 10 en
   `hybride`, 9 contre 7 et 10 en `llm`). Les séries v1.0 de novembre (1 fausse dans chaque
   mode) ont été mesurées dans un autre environnement : Ollama répondait 3 fois moins vite avec
   le même modèle et les mêmes réglages. La cause exacte n'est pas établie.
3. **La 2.0 trouve un peu plus de vraies techniques** en mode `llm` (7 et 9 exactes contre 6
   pour la v1.0 aujourd'hui), avec un bruit comparable.
4. **Une seule série ne suffit pas** : deux séries 2.0 au code presque identique donnent 9 puis
   7 exactes. Les écarts d'une ou deux techniques sont du bruit.

## Séries du tag `v2.0-rc` (température 0, graine 42)

| Mode | Série | Exactes | Même famille | Fausses | JSON valides |
| --- | --- | --- | --- | --- | --- |
| `llm` | `dev_gemma4_v2_llm` | **10** | 4 | 10 | 12/12 |
| `hybride` | `dev_gemma4_v2_hybride` | 1 | 1 | 12 | 12/12 |

Mode `llm` : 10 des 12 techniques attendues proposées avec une preuve vérifiée (manquent T1560
au sens strict, proposée en T1560.001, et T1105). Mode `hybride` : la liste officielle reste à
10/12 (précision 100 %), les suggestions du LLM restent surtout fausses, comme pour la v1.0
relancée dans le même environnement.

## Séries d'aujourd'hui à température 0.1 (même environnement)

| Mode | Code | Série | Exactes | Même famille | Fausses | JSON valides |
| --- | --- | --- | --- | --- | --- | --- |
| `llm` | v1.0 | `dev_gemma4_v1_temoin_llm` | 6 | 1 | 9 | 12/12 |
| `llm` | 2.0 (`36d12a1`) | 1re série, dans `cffe961` | 9 | 3 | 7 | 12/12 (1 réparé) |
| `llm` | 2.0 (`aa6fc9b`) | dans `91bb05d` | 7 | 2 | 10 | 12/12 (1 réparé) |
| `hybride` | v1.0 | `dev_gemma4_v1_temoin_hybride` | 1 | 0 | 12 | 12/12 |
| `hybride` | 2.0 (`36d12a1`, avec candidates) | 1re série, dans `cffe961` | 1 | 2 | 13 | 12/12 |
| `hybride` | 2.0 (`aa6fc9b`, sans candidates) | dans `91bb05d` | 1 | 0 | 10 | 12/12 |

## Séries de novembre (référence de la soutenance, autre environnement)

| Mode | Code | Série | Exactes | Même famille | Fausses |
| --- | --- | --- | --- | --- | --- |
| `llm` | v1.0 | `dev_gemma4_llm` | 4 | 0 | 1 |
| `hybride` | v1.0 | `dev_gemma4_hybride` | 0 | 0 | 1 |

## Observations

- **Fausses suggestions** : plausibles par le type de preuve, fausses par le sens (`arp -a` vu
  comme un empoisonnement ARP, une résolution DNS comme un canal C2). Le contrôle de pertinence
  (D12) ne les arrête pas.
- **JSON** : la première série `llm` 2.0 avait perdu 3 brouillons sur 12 (une technique sans
  `evidence` invalidait tout le brouillon) ; corrigé par `reparer_brouillon` (`36d12a1`).
- **Ratée partout en mode `llm`** : T1105 (T10).
