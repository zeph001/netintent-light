# netintent-light

Administration d'un réseau SDN par intentions en langage naturel (ONOS, Mininet, Ollama).

Travail de maîtrise de **Youcef Bouguerrouma**, École de technologie supérieure (ÉTS), sous la direction de M. Michel Kadoch.


## Contenu

- `netintent_light.py` : script principal. Le modèle de langage traduit une demande en règle ONOS ; le code vérifie et corrige cette règle avant de l'installer.
- `topo_8h_6s.py` : topologie Mininet de test (8 hôtes, 6 commutateurs Open vSwitch).

## Base du travail

Adaptation partielle de la méthode NetIntent : Hossain, M. K. et Aljoby, W. (2025), IEEE Open Journal of the Communications Society, https://arxiv.org/abs/2507.14398

Code de la méthode originale : https://github.com/Muhammadkamrul/NetIntent

## Lancement

1. Démarrer ONOS : `sudo /opt/onos/bin/onos-service start`, puis activer les applications `org.onosproject.pipelines.basic`, `org.onosproject.fwd` et `org.onosproject.openflow`.
2. Lancer la topologie : `sudo mn -c` puis `sudo python3 topo_8h_6s.py`
3. Lancer une demande : `python3 netintent_light.py "<demande>"`

Autres modes : `--stats`, `--find-blocked`, `--find-risks`, `--monitor`, `--unblock "<phrase avec 2 MAC>"`.

## Scripts d'étude et résultats

Ces scripts utilisent `netintent_light.py` sans le modifier. Ils se lancent dans la VM ONOS, avec la topologie Mininet démarrée (`pingall` à 0 %). Chaque étude écrit un fichier CSV avec les résultats bruts.

| Fichier | Rôle | Résultats bruts |
|---|---|---|
| `etude_fenetre.py` | Compare des fenêtres de mesure de 2, 5 et 10 s sur un lien saturé (10 essais chacune) | `resultats_fenetre.csv` |
| `etude_surveillance.py` | Mesure le délai de détection d'une saturation et les alertes pour des flux de 2, 3 et 3,4 Mbps | `resultats_surveillance.csv` |
| `etude_prompt.py` | Compare le placement des règles proposé par le modèle avec le prompt d'origine et avec un prompt qui affiche la topologie lue dans ONOS (20 demandes) | `resultats_prompt.csv` |
| `etude_demandes2.py` | Reformulations, autorisations et demandes ambiguës sur d'autres paires d'hôtes (10 cas) | `resultats_demandes2.csv` |
| `essais_demandes.py` | Fonctions utilisées par `etude_demandes2.py` | |
| `analyseur_simple.py` | Analyseur sans modèle (expressions régulières), point de comparaison | |

Lancement, par exemple : `sudo -v` puis `python3 etude_surveillance.py`.

## Essais sur l'infrastructure Cloud (OpenNebula)

Ces essais utilisent deux machines virtuelles créées par OpenNebula, branchées sur le pont Open vSwitch `br0` que commande ONOS (adresses 192.168.1.2 et 192.168.1.3). Ils n'utilisent pas Mininet et ne modifient pas `netintent_light.py`.

| Fichier | Rôle | Résultats bruts |
|---|---|---|
| `essais_conflits_cloud.py` | Refait les six scénarios de détection de conflits sur le pont `br0` | `resultats_conflits_cloud.md` |
| `nebula_noms.py` | Lit l'inventaire d'OpenNebula (lecture seule), remplace les noms des machines par leurs adresses MAC, puis appelle `netintent_light.py` | |
| `essais_placement_cloud.py` | Dix demandes de blocage (règle non installée) sur deux ponts `br0` et `br1` reliés, une machine sur chacun ; compare le commutateur proposé par le modèle, le commutateur final et celui où ONOS situe la source | `resultats_placement_cloud.md` |
| | Journal des demandes de blocage (cycles 2 à 5, puis une demande par noms) | `cycles_cloud.log` |

Exemples : `python3 nebula_noms.py "Bloque toute communication entre vmmmmmmm et vm2"` puis `python3 nebula_noms.py --unblock "Débloque vmmmmmmm et vm2"`. Les identifiants d'OpenNebula sont demandés au clavier (ou variable `ONE_AUTH`).
