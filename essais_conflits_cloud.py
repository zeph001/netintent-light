#!/usr/bin/env python3
"""
essais_conflits_cloud.py : teste la détection des conflits (netintent_light.py) sur le
pont Open vSwitch br0 de l'infrastructure Cloud, avec deux machines virtuelles OpenNebula.

Pour chaque scénario, le script :
  1. installe dans ONOS une règle "existante" sur le pont br0 (ONOS REST),
  2. lance netintent_light.py avec la demande "bloque vmmmmmmm <-> vm2" en mode essai
     (la nouvelle règle n'est PAS installée, variable SANS_INSTALLATION=1),
  3. lit le type de conflit affiché par le script,
  4. supprime la règle existante.

Prérequis : ONOS et Ollama lancés ; netintent_light.py dans le même dossier.
Aucune règle de blocage ne doit être active sur br0 (faire --find-blocked avant).

    python3 essais_conflits_cloud.py

Résultats : resultats_conflits_cloud.md, journaux_conflits_cloud/
"""
import json
import os
import re
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "netintent_light.py")
LOG_DIR = os.path.join(HERE, "journaux_conflits_cloud")
ONOS = "http://localhost:8181/onos/v1"
AUTH = ("onos", "rocks")

DEV = "of:00004e3a6a8d5747"          # pont br0 (Open vSwitch sur la VM ovs)
SRC = "02:00:C0:A8:01:02"            # machine virtuelle vmmmmmmm (192.168.1.2)
DST = "02:00:C0:A8:01:03"            # machine virtuelle vm2 (192.168.1.3)
AUTRE = "52:54:00:A2:6E:44"          # autre hôte vu par ONOS sur br0
INTENT = f"Bloque toute communication entre l'hôte {SRC} et l'hôte {DST}"


def regle(priorite, src, dst, sortie=None, criteres_en_plus=None, seulement_dst=False):
    crit = [{"type": "ETH_DST", "mac": dst}]
    if not seulement_dst:
        crit.insert(0, {"type": "ETH_SRC", "mac": src})
    if criteres_en_plus:
        crit += criteres_en_plus
    instr = [{"type": "OUTPUT", "port": str(sortie)}] if sortie else []
    return {"priority": priorite, "timeout": 0, "isPermanent": True, "deviceId": DEV,
            "treatment": {"instructions": instr}, "selector": {"criteria": crit}}


def installer(r):
    resp = requests.post(f"{ONOS}/flows/{DEV}", json=r, auth=AUTH, timeout=15)
    if resp.status_code >= 300:
        raise RuntimeError(f"Installation de la règle existante refusée : {resp.status_code} {resp.text}")
    flow_id = resp.headers.get("Location", "").rstrip("/").split("/")[-1]
    return flow_id


def supprimer(flow_id):
    if flow_id:
        requests.delete(f"{ONOS}/flows/{DEV}/{flow_id}", auth=AUTH, timeout=15)


def lancer():
    env = dict(os.environ, SANS_INSTALLATION="1")
    t0 = time.time()
    r = subprocess.run([sys.executable, SCRIPT, INTENT], input="n\n", capture_output=True,
                       text=True, env=env)
    return r.stdout + r.stderr, time.time() - t0


def lire(out):
    p = re.findall(r'"priority":\s*(\d+)', out)
    types = re.findall(r"Type : (.+)", out)
    n_regles = re.search(r"Règles examinées : (\d+)", out)
    t_conf = re.search(r"Vérification des conflits terminée en ([\d.]+)s", out)
    return {
        "priorite_nouvelle": int(p[-1]) if p else None,
        "types": types,
        "nb_regles": int(n_regles.group(1)) if n_regles else None,
        "temps_conflits_s": float(t_conf.group(1)) if t_conf else None,
    }


def main():
    os.makedirs(LOG_DIR, exist_ok=True)

    # Étape 0 : priorité que le modèle donne à la nouvelle règle (sans règle existante)
    out0, _ = lancer()
    p = lire(out0)["priorite_nouvelle"]
    if p is None:
        print("Impossible de lire la priorité de la nouvelle règle. Voir le journal.")
        open(os.path.join(LOG_DIR, "etape0.txt"), "w", encoding="utf-8").write(out0)
        sys.exit(1)
    print(f"Priorité de la nouvelle règle : {p}\n")

    scenarios = [
        ("1. Doublon", "doublon",
         regle(p, SRC, DST)),
        ("2. Contradiction (même priorité, action opposée)", "contradiction",
         regle(p, SRC, DST, sortie=3)),
        ("3. Règle masquée (priorité supérieure, mêmes critères)", "règle masquée",
         regle(p + 10000, SRC, DST, sortie=3)),
        ("4. Règle masquée (priorité supérieure, critères plus larges : ETH_DST seul)",
         "règle masquée",
         regle(p + 10000, SRC, DST, sortie=3, seulement_dst=True)),
        ("5. Pas de conflit : autre hôte", None,
         regle(p, SRC, AUTRE, sortie=3)),
        ("6. Pas de conflit : règle moins prioritaire (type fwd)", None,
         regle(max(p - 100, 1), SRC, DST, sortie=3)),
    ]

    lignes = ["| Scénario | Attendu | Observé | Priorité nouvelle | Règles examinées | Temps vérification (s) | OK |",
              "|---|---|---|---|---|---|---|"]
    n_ok = 0
    for i, (nom, attendu, r) in enumerate(scenarios, 1):
        flow_id = ""
        try:
            flow_id = installer(r)
            time.sleep(2)
            out, _ = lancer()
        finally:
            supprimer(flow_id)
            time.sleep(1)
        with open(os.path.join(LOG_DIR, f"scenario_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(out)
        d = lire(out)
        observe = d["types"][0] if d["types"] else None
        ok = (observe == attendu)
        n_ok += ok
        lignes.append("| {} | {} | {} | {} | {} | {} | {} |".format(
            nom, attendu or "aucun conflit", observe or "aucun conflit", d["priorite_nouvelle"],
            d["nb_regles"], d["temps_conflits_s"], "oui" if ok else "NON"))
        print(lignes[-1])

    lignes.append("")
    lignes.append(f"Scénarios réussis : {n_ok}/{len(scenarios)}")
    open(os.path.join(HERE, "resultats_conflits_cloud.md"), "w", encoding="utf-8").write("\n".join(lignes) + "\n")
    print("\n" + lignes[-1])
    print("Fichiers : resultats_conflits_cloud.md, journaux_conflits_cloud/")


if __name__ == "__main__":
    main()
