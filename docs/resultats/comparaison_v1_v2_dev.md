# v1.0 et 2.0 : jeu de développement T01 à T12

**Modèle : gemma4:e4b** (Ollama, contexte 8192), mêmes échantillons et mêmes collectes.
v1.0 : `dev_gemma4_llm`, `dev_gemma4_hybride` (tag `v1.0-soutenance`). 2.0 : `dev_gemma4_v2_llm`,
`dev_gemma4_v2_hybride` (branche `malsight-2.0`, pas 9 à 13 de D12). Validation non mesurée (D4).

## Liste officielle (outils : règles D7, capa)

Inchangée : `hybride` 10/12, précision 100 %, en v1.0 comme en 2.0 ; `llm` 0/12 par
construction (D10 : le LLM ne classe pas).

## Suggestions du LLM (à valider par l'analyste)

« Même famille » : la technique parente ou une sœur d'une technique attendue (D9 tolérant).

| Mode | Version | Exactes | Même famille | Fausses | Total | JSON valides |
| --- | --- | --- | --- | --- | --- | --- |
| `llm` | v1.0 | 4 | 0 | 1 | 5 | 12/12 |
| `llm` | 2.0 | **9** | 3 | 7 | 19 | 12/12 (1 réparé) |
| `hybride` | v1.0 | 0 | 0 | 1 | 1 | 12/12 |
| `hybride` | 2.0 | 1 | 2 | **13** | 16 | 12/12 |

- **Mode `llm`** : 9 des 12 techniques attendues proposées avec une preuve vérifiée, contre 4 ;
  nouvelles : T1053.005, T1037.001, T1112, T1082 (T07), T1016. Le prix : 7 fausses (T1071.004
  deux fois, T1137.002, T1027.011, T1018, T1574.011, T1027.015).
- **Mode `hybride`** : les règles trouvent déjà la technique ; le prompt demande au LLM de ne
  pas les répéter, il propose donc d'autres candidates, presque toutes fausses.
- **Ratée dans les deux modes** : T1105 (T10), dont le téléchargement n'apparaît que comme un
  domaine.
- **Fausses suggestions** : correctes par le type de preuve (le contrôle de pertinence les
  laisse passer), fausses par le sens : `arp -a` vu comme un empoisonnement ARP, `route print`
  comme un processeur d'impression, une résolution DNS comme un canal C2 en DNS.
- **JSON** : une première série `llm` 2.0 avait perdu 3 brouillons sur 12 (une technique sans
  `evidence` invalidait tout le brouillon) ; corrigé (`reparer_brouillon`), série relancée.
- **Temps** : 53 s par échantillon en moyenne contre 150 s en v1.0, sans changement de modèle
  ni de contexte ; la cause n'est pas établie (version d'Ollama, pilote) : ne pas l'attribuer
  à la 2.0.
