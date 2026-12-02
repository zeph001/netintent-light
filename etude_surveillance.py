#!/usr/bin/env python3
"""
etude_surveillance.py : délai de détection et fausses alertes de la supervision (fenêtre de 10 s).
Utilise netintent_light.py (v8) sans le modifier. L'appel au modèle est désactivé pendant la mesure.
À lancer dans la VM ONOS, Mininet démarré (pingall à 0 %) :
    sudo -v
    python3 etude_surveillance.py
Résultats : resultats_surveillance.csv
Partie A : flux de 10 Mbps (lien de 5 Mbps saturé) -> délai entre le début du flux et la fin de la
           première fenêtre de mesure qui signale la saturation.
Partie B : flux modérés (2, 3 et 3,4 Mbps, soit 40, 60 et 68 % du lien) -> nombre d'alertes (fausses alertes).
"""
import contextlib, csv, io, subprocess, time
import netintent_light as nl

nl.call_ollama = lambda *a, **k: ""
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


def ping_ok():
    sur_hote(7, ["ping", "-c", "2", "-W", "1", "10.0.0.11"])
    r = sur_hote(1, ["ping", "-c", "2", "-W", "1", "10.0.0.17"])
    return "0% packet loss" in r.stdout


def mesure():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = nl.monitor_link_utilization()          # fenêtre par défaut (10 s)
    for r in res:
        if frozenset([r["src"], r["dst"]]) == PAIRE:
            return r["throughput_mbps"], r["utilization_pct"]
    return None, None


def essai(debit_mbps, duree, mesures):
    """Lance un flux, enchaîne `mesures` fenêtres. Retourne (ping_ok, [(t, mbps, pct), ...])."""
    ok = ping_ok()
    t0 = time.time()
    cl = sur_hote(1, ["iperf", "-c", "10.0.0.17", "-u", "-b", f"{debit_mbps}M", "-t", str(duree)], fond=True)
    res = []
    for _ in range(mesures):
        d, p = mesure()
        res.append((round(time.time() - t0, 1), d, p))
    cl.wait()
    time.sleep(10)
    return ok, res


def main():
    seuil = nl.CONGESTION_THRESHOLD_PCT
    lignes = []
    sur_hote(7, ["iperf", "-s", "-u"], fond=True)
    time.sleep(2)
    # Partie A : délai de détection (flux 10 Mbps, 3 fenêtres de 10 s à la suite)
    for i in range(1, ESSAIS + 1):
        ok, res = essai(10, 40, 3)
        delai = next((t for t, d, p in res if p is not None and p >= seuil), None)
        lignes.append({"partie": "A", "debit_flux_mbps": 10, "essai": i, "ping_ok": ok,
                       "delai_detection_s": delai, "mesures": res})
        print(f"A essai {i}/{ESSAIS} : ping {'OK' if ok else 'KO'}, détection après {delai} s, mesures {res}", flush=True)
    # Partie B : fausses alertes (flux modérés, 2 fenêtres de 10 s)
    for rate in (2, 3, 3.4):
        for i in range(1, ESSAIS + 1):
            ok, res = essai(rate, 30, 2)
            alertes = sum(1 for t, d, p in res if p is not None and p >= seuil)
            lignes.append({"partie": "B", "debit_flux_mbps": rate, "essai": i, "ping_ok": ok,
                           "alertes": alertes, "mesures": res})
            print(f"B {rate} Mbps essai {i}/{ESSAIS} : ping {'OK' if ok else 'KO'}, alertes {alertes}, mesures {res}", flush=True)
    subprocess.run(["sudo", "pkill", "-f", "iperf"], capture_output=True)
    cols = ["partie", "debit_flux_mbps", "essai", "ping_ok", "delai_detection_s", "alertes", "mesures"]
    with open("resultats_surveillance.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=cols)
        wr.writeheader()
        for l in lignes:
            wr.writerow({c: l.get(c, "") for c in cols})
    print("Terminé : resultats_surveillance.csv")


if __name__ == "__main__":
    main()
