# Placement de la règle de blocage sur deux ponts (br0 et br1)

Montage : vmmmmmmm (02:00:C0:A8:01:02) sur br0, vm2 (02:00:C0:A8:01:14) sur br1.
Dix demandes de blocage en mode essai (règle non installée), source alternée.

| Demande | Source | Attendu | Modèle | Après correction | Génération (s) |
|---|---|---|---|---|---|
| 1 (reprise) | vmmmmmmm | br0 | br0 | br0 | 27,5 |
| 2 | vm2 | br1 | br0 | br1 | 33,6 |
| 3 | vmmmmmmm | br0 | br0 | br0 | 31,8 |
| 4 | vm2 | br1 | br0 | br1 | 35,3 |
| 5 | vmmmmmmm | br0 | br0 | br0 | 24,6 |
| 6 | vm2 | br1 | br0 | br1 | 32,8 |
| 7 | vmmmmmmm | br0 | br0 | br0 | 19,9 |
| 8 | vm2 | br1 | br0 | br1 | 20,0 |
| 9 | vmmmmmmm | br0 | br0 | br0 | 27,2 |
| 10 | vm2 | br1 | br0 | br1 | 21,1 |

Modèle seul : 5/10. Après correction par le code : 10/10.
La demande 1 n'avait pas reçu de réponse au premier passage (délai de 120 s dépassé, démarrage du modèle) ; elle a été refaite seule.
