#!/usr/bin/env python3
"""
nebula_noms.py : lit l'inventaire d'OpenNebula (lecture seule) et remplace les noms
de machines virtuelles par leurs adresses MAC, puis appelle netintent_light.py
(non modifié).

    python3 nebula_noms.py --inventaire
    python3 nebula_noms.py "Bloque toute communication entre vmmmmmmm et vm2"
    python3 nebula_noms.py --unblock "Débloque vmmmmmmm et vm2"

Identifiants : variable ONE_AUTH=oneadmin:motdepasse, sinon demandés au clavier.
Adresse de l'API : variable ONE_URL (défaut http://192.168.122.22:2633/RPC2).
"""
import getpass
import os
import re
import subprocess
import sys
import xmlrpc.client
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "netintent_light.py")
URL = os.environ.get("ONE_URL", "http://192.168.122.22:2633/RPC2")


def inventaire():
    auth = os.environ.get("ONE_AUTH") or getpass.getpass("Identifiants OpenNebula (oneadmin:motdepasse) : ")
    srv = xmlrpc.client.ServerProxy(URL)
    reponse = srv.one.vmpool.info(auth, -2, -1, -1, -1)
    if not reponse[0]:
        sys.exit("OpenNebula a refusé la requête : " + str(reponse[1]))
    machines = {}
    for vm in ET.fromstring(reponse[1]).findall("VM"):
        nom = vm.findtext("NAME")
        nic = vm.find("TEMPLATE/NIC")
        if nom and nic is not None and nic.findtext("MAC"):
            machines[nom] = {"ip": nic.findtext("IP"), "mac": nic.findtext("MAC").upper(),
                             "etat": vm.findtext("LCM_STATE")}
    return machines


def main():
    args = sys.argv[1:]
    if args == ["--inventaire"]:
        for nom, d in inventaire().items():
            print(f"{nom:15} IP {d['ip']:15} MAC {d['mac']}  état {d['etat']}")
        return 0
    option = []
    if args and args[0].startswith("--"):
        option, args = [args[0]], args[1:]
    if not args:
        sys.exit(__doc__)
    phrase = " ".join(args)
    machines = inventaire()
    for nom in sorted(machines, key=len, reverse=True):
        motif = r"(?<![\w-])" + re.escape(nom) + r"(?![\w-])"
        if re.search(motif, phrase):
            phrase = re.sub(motif, machines[nom]["mac"], phrase)
            print(f"OpenNebula : {nom} = {machines[nom]['mac']} ({machines[nom]['ip']})")
    print("Demande transmise au script : " + phrase + "\n")
    return subprocess.run([sys.executable, SCRIPT] + option + [phrase]).returncode


if __name__ == "__main__":
    sys.exit(main())
