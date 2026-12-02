#!/usr/bin/env python3
"""
etude_fenetre.py : effet de la fenêtre de mesure (2, 5 et 10 s) sur la détection d'une saturation.
Utilise netintent_light.py sans le modifier (import). L'appel au modèle est désactivé
pendant la mesure, pour ne mesurer que la détection.
À lancer dans la VM ONOS, Mininet démarré (pingall à 0 %) :
    sudo -v
    python3 etude_fenetre.py
Résultat : resultats_fenetre.csv
"""
import contextlib, csv, io, subprocess, sys, time
import netintent_light as nl

nl.call_ollama = lambda *a, **k: ""          # pas d'appel au modèle ici
FENETRES = [2, 5, 10]
ESSAIS = 10
PAIRE = frozenset(["of:0000000000000005", "of:0000000000000006"])   # lien r1-r2


def pid(n):
    out = subprocess.run(["pgrep", "-f", f"mininet:h{n}$"], capture_output=True, text=True).stdout.split()
    if not out:
        raise RuntimeError(f"h{n} introuvable : Mininet est-il démarré ?")
    return out[0]


def sur_hote(n, cmd, fond=False):
    full = ["sudo", "mnexec", "-a", pid(n)] + cmd
    if fond:
        return subprocess.Popen(full, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(full, capture_output=True, text=True)


def perte(src, dst_ip):
    r = sur_hote(src, ["ping", "-c", "2", "-W", "1", dst_ip])
    return "0% packet loss" in r.stdout


def mesure(fenetre):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = nl.monitor_link_utilization(interval=fenetre)
    for r in res:
        if frozenset([r["src"], r["dst"]]) == PAIRE:
            return r["throughput_mbps"], r["utilization_pct"]
    return None, None


def main():
    lignes = []
    sur_hote(7, ["iperf", "-s", "-u"], fond=True)
    time.sleep(2)
    for w in FENETRES:
        for i in range(1, ESSAIS + 1):
            sur_hote(7, ["ping", "-c", "2", "-W", "1", "10.0.0.11"])
            ok = perte(1, "10.0.0.17")
            cl = sur_hote(1, ["iperf", "-c", "10.0.0.17", "-u", "-b", "10M", "-t", "25"], fond=True)
            time.sleep(8)
            debit, pct = mesure(w)
            cl.wait()
            detecte = (pct is not None and pct >= nl.CONGESTION_THRESHOLD_PCT)
            lignes.append({"fenetre_s": w, "essai": i, "ping_ok": ok, "debit_mbps": debit,
                           "utilisation_pct": pct, "detecte": detecte})
            print(f"fenêtre {w} s, essai {i}/{ESSAIS} : ping {'OK' if ok else 'KO'}, "
                  f"{debit} Mbps, {pct} %, détecté={detecte}", flush=True)
            time.sleep(10)
    subprocess.run(["sudo", "pkill", "-f", "iperf"], capture_output=True)
    with open("resultats_fenetre.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(lignes[0].keys()))
        wr.writeheader(); wr.writerows(lignes)
    print("Terminé : resultats_fenetre.csv")


if __name__ == "__main__":
    main()
