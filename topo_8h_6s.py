"""
topo_8h_6s.py
-----------------
Topologie personnalisee pour Mininet : 6 switches (dont r1/r2 qui jouent
le role de switches d'agregation "routeurs"), 8 hotes -- tout pilote
directement par ONOS via OpenFlow.

Architecture (arbre) :
              r1 --- r2
             /  \\      \\  \\
           s1   s2     s3   s4
          / \\   / \\   / \\   / \\
         h1 h2 h3 h4 h5 h6 h7 h8

r1 et r2 sont ici de simples switches OVS (pas des hosts Linux avec
routage IP) : ONOS les pilote directement, exactement comme s1-s4.
Comme il n'y a plus de routage L3 reel, tous les hotes sont places
sur le MEME sous-reseau (10.0.0.0/24) -- la connectivite entre-eux
passe entierement par le forwarding niveau 2 gere par ONOS a travers
toute l'arborescence de switches.

Toutes les adresses MAC et IP sont fixees explicitement pour rester
stables d'un lancement a l'autre.

Usage :
    sudo python3 topo_8h_6s.py
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink


def build():
    net = Mininet(controller=None, switch=OVSKernelSwitch, link=TCLink, autoSetMacs=False)

    print("*** Ajout du controleur ONOS distant")
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)

    print("*** Ajout des 6 switches (s1-s4 + r1, r2 comme switches d'agregation)")
    # DPID fixes explicitement pour eviter toute collision -- par defaut,
    # Mininet derive le DPID en extrayant les chiffres du NOM du switch,
    # donc 's1' et 'r1' obtenaient tous les deux le DPID '...0001' !
    s1 = net.addSwitch('s1', protocols='OpenFlow10', dpid='0000000000000001')
    s2 = net.addSwitch('s2', protocols='OpenFlow10', dpid='0000000000000002')
    s3 = net.addSwitch('s3', protocols='OpenFlow10', dpid='0000000000000003')
    s4 = net.addSwitch('s4', protocols='OpenFlow10', dpid='0000000000000004')
    r1 = net.addSwitch('r1', protocols='OpenFlow10', dpid='0000000000000005')
    r2 = net.addSwitch('r2', protocols='OpenFlow10', dpid='0000000000000006')

    print("*** Ajout des 8 hotes, IP et MAC fixes, tous sur 10.0.0.0/24")
    h1 = net.addHost('h1', ip='10.0.0.11/24', mac='00:00:00:00:01:01')
    h2 = net.addHost('h2', ip='10.0.0.12/24', mac='00:00:00:00:01:02')
    h3 = net.addHost('h3', ip='10.0.0.13/24', mac='00:00:00:00:02:01')
    h4 = net.addHost('h4', ip='10.0.0.14/24', mac='00:00:00:00:02:02')
    h5 = net.addHost('h5', ip='10.0.0.15/24', mac='00:00:00:00:03:01')
    h6 = net.addHost('h6', ip='10.0.0.16/24', mac='00:00:00:00:03:02')
    h7 = net.addHost('h7', ip='10.0.0.17/24', mac='00:00:00:00:04:01')
    h8 = net.addHost('h8', ip='10.0.0.18/24', mac='00:00:00:00:04:02')

    print("*** Creation des liens")
    # Hotes <-> switches d'acces
    net.addLink(h1, s1, bw=100)
    net.addLink(h2, s1, bw=100)
    net.addLink(h3, s2, bw=100)
    net.addLink(h4, s2, bw=100)
    net.addLink(h5, s3, bw=100)
    net.addLink(h6, s3, bw=100)
    net.addLink(h7, s4, bw=100)
    net.addLink(h8, s4, bw=100)

    # Switches d'acces <-> switches d'agregation (r1, r2)
    net.addLink(s1, r1, bw=20)
    net.addLink(s2, r1, bw=20)
    net.addLink(s3, r2, bw=20)
    net.addLink(s4, r2, bw=20)

    # Liaison backbone entre les deux switches d'agregation -- volontairement
    # plus etroite (5 Mbps) : c'est le goulot d'etranglement le plus probable
    # de cette topologie, deja identifie comme point de defaillance unique
    # par --find-risks.
    net.addLink(r1, r2, bw=5)

    print("*** Demarrage du reseau")
    net.build()
    net.get('c0').start()
    for sw in (s1, s2, s3, s4, r1, r2):
        sw.start([net.get('c0')])

    print("*** Reseau pret -- 6 switches, tous pilotes par ONOS")
    print("*** Bande passante : acces=100Mbps, agregation=20Mbps, backbone(r1-r2)=5Mbps")
    print("*** Arbre : r1-r2 (backbone), r1->(s1,s2), r2->(s3,s4)")
    print("*** Tous les hotes sur 10.0.0.0/24 :")
    print("***   h1=10.0.0.11 h2=10.0.0.12 (sous s1)")
    print("***   h3=10.0.0.13 h4=10.0.0.14 (sous s2)")
    print("***   h5=10.0.0.15 h6=10.0.0.16 (sous s3)")
    print("***   h7=10.0.0.17 h8=10.0.0.18 (sous s4)")

    CLI(net)
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    build()
