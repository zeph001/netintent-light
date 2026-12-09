| Scénario | Attendu | Observé | Priorité nouvelle | Règles examinées | Temps vérification (s) | OK |
|---|---|---|---|---|---|---|
| 1. Doublon | doublon | doublon | 60 | 1 | 0.01 | oui |
| 2. Contradiction (même priorité, action opposée) | contradiction | contradiction | 60 | 1 | 0.26 | oui |
| 3. Règle masquée (priorité supérieure, mêmes critères) | règle masquée | règle masquée | 60 | 1 | 0.02 | oui |
| 4. Règle masquée (priorité supérieure, critères plus larges : ETH_DST seul) | règle masquée | règle masquée | 60 | 1 | 0.0 | oui |
| 5. Pas de conflit : autre hôte | aucun conflit | aucun conflit | 60 | 1 | 0.01 | oui |
| 6. Pas de conflit : règle moins prioritaire (type fwd) | aucun conflit | aucun conflit | 60 | 1 | 0.01 | oui |

Scénarios réussis : 6/6
