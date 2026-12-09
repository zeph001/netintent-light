#!/usr/bin/env python3
"""
essais_placement_cloud.py : placement des règles de blocage sur deux ponts Open vSwitch
(br0 et br1, reliés entre eux) avec deux machines virtuelles OpenNebula, une sur chaque pont.

Pour chaque demande, le script lance netintent_light.py en mode essai (la règle n'est PAS
installée, variable SANS_INSTALLATION=1) et note :
  - le commutateur proposé par le modèle,
  - le commutateur final (après correction par le code),
  - le commutateur attendu : celui où ONOS situe l'hôte SOURCE (lu dans /hosts).

Prérequis : ONOS et Ollama lancés ; les deux machines ont échangé du trafic (ONOS les connaît) ;
netintent_light.py dans le même dossier.

    python3 essais_placement_cloud.py

Résultats : resultats_placement_cloud.csv, resultats_placement_cloud.md,
journaux_placement_cloud/
"""
import csv
import os
import re
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "netintent_light.py")
LOG_DIR = os.path.join(HERE, "journaux_placement_cloud")
ONOS = "http://localhost:8181/onos/v1"
AUTH = ("onos", "rocks")

VM_A = "02:00:C0:A8:01:02"   # vmmmmmmm, sur br0
VM_B = "02:00:C0:A8:01:14"   # vm2, sur br1 (192.168.1.20)

# 10 demandes : cinq avec la source sur br0, cinq avec la source sur br1
CASES = [(VM_A, VM_B), (VM_B, VM_A)] * 5


def emplacements():
    """Commutateur où ONOS situe chaque hôte, en ignorant les ports qui sont des liens entre commutateurs."""
    liens = requests.get(f"{ONOS}/links", auth=AUTH, timeout=15).json()["links"]
    ports_liens = {(l["src"]["device"], l["src"]["port"]) for l in liens}
    hotes = requests.get(f"{ONOS}/hosts", auth=AUTH, timeout=15).json()["hosts"]
    res = {}
    for h in hotes:
        for loc in h.get("locations", []):
            if (loc["elementId"], loc["port"]) not in ports_liens:
                res[h["mac"].upper()] = loc["elementId"]
    return res


def lancer(intent):
    env = dict(os.environ, SANS_INSTALLATION="1")
    t0 = time.time()
    r = subprocess.run([sys.executable, SCRIPT, intent], input="n\n", capture_output=True,
                       text=True, env=env)
    return r.stdout + r.stderr, time.time() - t0


def lire(out):
    ids = re.findall(r'"deviceId":\s*"(of:[0-9a-f]+)"', out)
    t_modele = re.search(r"JSON généré par le modèle en ([\d.]+)s", out)
    return {
        "modele_device": ids[0] if ids else None,
        "device_final": ids[-1] if ids else None,
        "temps_modele_s": float(t_modele.group(1)) if t_modele else None,
        "echec": "ÉCHEC" in out,
    }


def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    lieux = emplacements()
    for m in (VM_A, VM_B):
        if m not in lieux:
            sys.exit(f"ONOS ne connaît pas encore {m} : faire d'abord un ping entre les deux machines.")
    print(f"ONOS situe {VM_A} sur {lieux[VM_A]} et {VM_B} sur {lieux[VM_B]}\n")

    lignes = []
    for i, (src, dst) in enumerate(CASES, 1):
        intent = f"Bloque toute communication entre l'hôte {src} et l'hôte {dst}"
        out, total = lancer(intent)
        with open(os.path.join(LOG_DIR, f"cas_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(out)
        d = lire(out)
        attendu = lieux[src]
        d.update({"cas": i, "source": src, "destination": dst, "commutateur_attendu": attendu,
                  "placement_modele_ok": d["modele_device"] == attendu,
                  "placement_final_ok": d["device_final"] == attendu,
                  "temps_total_s": round(total, 1)})
        lignes.append(d)
        print(i, src, "->", dst, "| attendu", attendu, "| modèle", d["modele_device"],
              "| final", d["device_final"], "|", d["temps_modele_s"], "s")

    champs = ["cas", "source", "destination", "commutateur_attendu", "modele_device", "device_final",
              "placement_modele_ok", "placement_final_ok", "temps_modele_s", "temps_total_s", "echec"]
    with open(os.path.join(HERE, "resultats_placement_cloud.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=champs)
        w.writeheader()
        for d in lignes:
            w.writerow({k: d[k] for k in champs})

    n = len(lignes)
    ok_m = sum(d["placement_modele_ok"] for d in lignes)
    ok_f = sum(d["placement_final_ok"] for d in lignes)
    resume = (f"Placement correct proposé par le modèle : {ok_m}/{n}\n"
              f"Placement correct après correction par le code : {ok_f}/{n}\n")
    open(os.path.join(HERE, "resultats_placement_cloud.md"), "w", encoding="utf-8").write(resume)
    print("\n" + resume)
    print("Fichiers : resultats_placement_cloud.csv, resultats_placement_cloud.md, journaux_placement_cloud/")


if __name__ == "__main__":
    main()
