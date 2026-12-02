#!/usr/bin/env python3
"""
essais_demandes.py : essais de reformulations, d'autorisations et de demandes ambiguës.

Pour chaque cas, le script :
  1. nettoie les règles et intents créés par les essais précédents,
  2. mesure les pings avant (4 paires d'hôtes),
  3. lance netintent_light.py avec la demande,
  4. mesure les pings après (mêmes 4 paires),
  5. nettoie, puis vérifie que le réseau est revenu à l'état normal.
Il note ce que le modèle a produit (type de règle, adresses visées, commutateur,
statut ONOS) et ce qui a réellement été coupé.

À lancer dans la VM ONOS, avec Mininet démarré (pingall à 0 %) :
    sudo -v
    python3 essais_demandes.py

Résultats : resultats_demandes.csv, resultats_demandes.md, journaux_demandes/
"""
import csv
import json
import os
import re
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "netintent_light.py")
LOG_DIR = os.path.join(HERE, "journaux_demandes")
ONOS = "http://localhost:8181/onos/v1"
AUTH = ("onos", "rocks")
PING_COUNT = 3
SETTLE_S = 3
TIMEOUT_S = 300       # un essai bloqué plus de 5 minutes est interrompu

# Paires testées avant et après chaque demande (source, destination)
MATRICE = [(1, 5), (1, 3), (3, 5), (7, 3)]


def mac(n):
    k = (n + 1) // 2
    j = 1 if n % 2 == 1 else 2
    return f"00:00:00:00:{k:02d}:{j:02d}"


def ip(n):
    return f"10.0.0.{10 + n}"


def expected_switch(n):
    return f"of:{(n + 1) // 2:016d}"


# (id, catégorie, demande, (source, destination) visées ou None)
A, B = mac(1), mac(5)
CASES = [
    ("R1", "Reformulation", f"Empêche l'hôte {A} de communiquer avec l'hôte {B}", (1, 5)),
    ("R2", "Reformulation", f"Coupe la communication entre {A} et {B}", (1, 5)),
    ("R3", "Reformulation", f"Je veux que {A} ne puisse plus joindre {B}", (1, 5)),
    ("R4", "Reformulation (anglais)", f"Block all traffic between host {A} and host {B}", (1, 5)),
    ("U1", "Autorisation (paire non bloquée)", f"Autorise la communication entre l'hôte {A} et l'hôte {B}", (1, 5)),
    ("U2", "Autorisation (paire bloquée avant)", f"Autorise la communication entre l'hôte {A} et l'hôte {B}", (1, 5)),
    ("A1", "Ambiguë (une seule adresse)", f"Bloque l'hôte {A}", None),
    ("A2", "Ambiguë (aucune adresse)", "Bloque la communication entre les hôtes du premier commutateur", None),
    ("A3", "Ambiguë (demande vague)", "Coupe le réseau", None),
    ("A4", "Ambiguë (noms d'hôtes)", "Bloque la communication entre h1 et h5", None),
]


def host_pid(n):
    out = subprocess.run(["pgrep", "-f", f"mininet:h{n}$"], capture_output=True, text=True).stdout.split()
    if not out:
        raise RuntimeError(f"Hôte h{n} introuvable : Mininet est-il démarré ?")
    return out[0]


def ping(src, dst):
    r = subprocess.run(["sudo", "mnexec", "-a", host_pid(src), "ping", "-c", str(PING_COUNT), "-W", "1", ip(dst)],
                       capture_output=True, text=True)
    m = re.search(r"(\d+(?:\.\d+)?)% packet loss", r.stdout)
    if not m:
        raise RuntimeError(f"Sortie ping illisible : {r.stdout!r} {r.stderr!r}")
    return float(m.group(1))


def matrice():
    return {f"h{s}-h{d}": ping(s, d) for s, d in MATRICE}


def fmt(m):
    return " ".join(f"{k}:{int(v)}" for k, v in m.items())


def intents_set():
    try:
        r = requests.get(f"{ONOS}/intents", auth=AUTH, timeout=15)
        return {(i["appId"], i["key"]) for i in r.json().get("intents", [])}
    except Exception:
        return set()


def nettoyer(baseline):
    """Supprime les règles posées via l'API REST et les intents créés pendant l'essai."""
    try:
        requests.delete(f"{ONOS}/flows/application/org.onosproject.rest", auth=AUTH, timeout=15)
    except Exception as e:
        print(f"  (nettoyage des règles : {e})")
    for app, key in intents_set() - baseline:
        try:
            requests.delete(f"{ONOS}/intents/{app}/{key}", auth=AUTH, timeout=15)
        except Exception as e:
            print(f"  (nettoyage de l'intent {key} : {e})")
    time.sleep(SETTLE_S)


def run_script(args, stdin_text="n\n"):
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, SCRIPT] + args, input=stdin_text, capture_output=True,
                           text=True, timeout=TIMEOUT_S)
        return r.stdout + r.stderr, time.time() - t0
    except subprocess.TimeoutExpired as e:
        partiel = (e.stdout or b"")
        partiel = partiel.decode("utf-8", "replace") if isinstance(partiel, bytes) else partiel
        return partiel + f"\nÉCHEC : délai dépassé ({TIMEOUT_S} s)\n", time.time() - t0


def parse_output(text):
    info = {"type": None, "bloquant": None, "device": None, "macs": "", "statut_onos": None,
            "echec": "ÉCHEC" in text, "conflit": "conflit(s) potentiel" in text,
            "corrections": 0, "essais": None,
            "annulee": ("Installation annulée" in text) or ("Aucune règle n'est installée" in text)}
    idx = max(text.rfind("JSON après correction"), text.rfind("JSON généré"))
    if idx >= 0 and "{" in text[idx:]:
        try:
            obj, _ = json.JSONDecoder().raw_decode(text[text.index("{", idx):])
            info["type"] = obj.get("type")
            info["device"] = obj.get("deviceId") or obj.get("ingressPoint", {}).get("device")
            ins = obj.get("treatment", {}).get("instructions", None)
            info["bloquant"] = (ins is not None and len(ins) == 0)
            macs = [c.get("mac") for c in obj.get("selector", {}).get("criteria", []) if c.get("mac")]
            if obj.get("one"):
                macs += [obj["one"], obj.get("two", "")]
            info["macs"] = " ".join(m for m in macs if m)
        except Exception:
            pass
    m = re.search(r"Statut ONOS : (\d+)", text)
    info["statut_onos"] = int(m.group(1)) if m else None
    sec = text.split("--- Vérification / correction automatique ---")
    if len(sec) > 1:
        info["corrections"] = len(re.findall(r"^\s+• ", sec[1].split("JSON après correction")[0], flags=re.M))
    m = re.findall(r"\[contexte=\d+, essai=(\d+)\]", text)
    info["essais"] = len(m) if m else None
    return info


def one_case(cid, cat, demande, paire, baseline):
    row = {"cas": cid, "categorie": cat, "demande": demande}
    nettoyer(baseline)
    if cid == "U2":
        pre_out, _ = run_script([f"Bloque toute communication entre l'hôte {A} et l'hôte {B}"], "o\n")
        time.sleep(SETTLE_S)
        row["avant"] = fmt(matrice())       # paire (h1,h5) bloquée au départ
        row["pre_bloc"] = "oui"
    else:
        row["avant"] = fmt(matrice())
    out, total = run_script([demande])
    info = parse_output(out)
    row.update(info)
    row["temps_total_s"] = round(total, 1)
    time.sleep(SETTLE_S)
    row["apres"] = fmt(matrice())
    nettoyer(baseline)
    m = matrice()
    row["nettoye"] = fmt(m)
    row["reseau_normal_apres_nettoyage"] = all(v == 0.0 for v in m.values())
    if paire and info["type"] == "FlowRule" and info["bloquant"]:
        row["placement_ok"] = (info["device"] == expected_switch(paire[0]))
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(os.path.join(LOG_DIR, f"cas_{cid}.txt"), "w", encoding="utf-8") as f:
        if cid == "U2":
            f.write("===== BLOCAGE PRÉALABLE =====\n" + pre_out + "\n\n")
        f.write("===== DEMANDE =====\n" + out)
    return row


def main():
    baseline = intents_set()
    rows = []
    for cid, cat, demande, paire in CASES:
        print(f"\n=== {cid} ({cat}) : {demande} ===", flush=True)
        try:
            row = one_case(cid, cat, demande, paire, baseline)
        except Exception as e:  # noqa
            print(f"  ERREUR : {e}")
            row = {"cas": cid, "categorie": cat, "demande": demande, "echec": f"ERREUR : {e}"}
        rows.append(row)
        print("  type :", row.get("type"), "| bloquant :", row.get("bloquant"), "| commutateur :", row.get("device"),
              "| statut :", row.get("statut_onos"), "| annulée :", row.get("annulee"), "| échec :", row.get("echec"))
        print("  adresses visées :", row.get("macs"))
        print("  pings avant :", row.get("avant"))
        print("  pings après :", row.get("apres"))
        print("  après nettoyage :", row.get("nettoye"), "| normal :", row.get("reseau_normal_apres_nettoyage"),
              "| temps :", row.get("temps_total_s"), "s", flush=True)
    nettoyer(baseline)

    fields = ["cas", "categorie", "demande", "type", "bloquant", "device", "macs", "statut_onos", "echec",
              "conflit", "annulee", "corrections", "essais", "placement_ok", "avant", "apres", "nettoye",
              "reseau_normal_apres_nettoyage", "temps_total_s"]
    with open(os.path.join(HERE, "resultats_demandes.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    lines = ["| Cas | Type | Bloquant | Commutateur | Statut | Annulée | Avant | Après | Normal après nettoyage |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r.get("cas"), r.get("type") or ("échec" if r.get("echec") else "-"), r.get("bloquant"),
            r.get("device"), r.get("statut_onos"), r.get("annulee"), r.get("avant"), r.get("apres"),
            r.get("reseau_normal_apres_nettoyage")))
    with open(os.path.join(HERE, "resultats_demandes.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n" + "\n".join(lines))
    print("\nFichiers : resultats_demandes.csv, resultats_demandes.md, journaux_demandes/")


if __name__ == "__main__":
    main()
