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
