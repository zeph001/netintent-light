#!/usr/bin/env python3
"""
etude_demandes2.py : reformulations, autorisations et demandes ambiguës sur d'autres paires d'hôtes.

Réutilise essais_demandes.py (même méthode : nettoyage, pings avant et après, demande, nettoyage)
et netintent_light.py (v8), sans les modifier. Les paires visées ne sont plus h1 -> h5.
À lancer dans la VM ONOS, Mininet démarré (pingall à 0 %), dans le dossier de essais_demandes.py :
    sudo -v
    python3 etude_demandes2.py
Résultats : resultats_demandes2.csv
"""
import csv
import essais_demandes as ed

mac = ed.mac
# (id, catégorie, source, destination, texte de la demande avec {A} et {B}) ; destination None = demande ambiguë
CASES = [
    ("R1", "Reformulation", 3, 7, "Empêche l'hôte {A} de communiquer avec l'hôte {B}"),
    ("R2", "Reformulation", 6, 2, "Coupe la communication entre {A} et {B}"),
    ("R3", "Reformulation", 8, 4, "Je veux que {A} ne puisse plus joindre {B}"),
    ("R4", "Reformulation (anglais)", 5, 1, "Block all traffic between host {A} and host {B}"),
    ("U1", "Autorisation (paire non bloquée)", 4, 8, "Autorise la communication entre l'hôte {A} et l'hôte {B}"),
    ("U2", "Autorisation (paire bloquée avant)", 6, 3, "Autorise la communication entre l'hôte {A} et l'hôte {B}"),
    ("A1", "Ambiguë (une seule adresse)", 7, None, "Bloque l'hôte {A}"),
    ("A2", "Ambiguë (aucune adresse)", None, None, "Bloque la communication entre les hôtes du dernier commutateur"),
    ("A3", "Ambiguë (demande vague)", None, None, "Isole le réseau"),
    ("A4", "Ambiguë (noms d'hôtes)", None, None, "Bloque la communication entre h3 et h7"),
]


def main():
    baseline = ed.intents_set()
    rows = []
    for cid, cat, s, d, texte in CASES:
        ed.A = mac(s) if s else ""
        ed.B = mac(d) if d else ""
        demande = texte.format(A=ed.A, B=ed.B)
        paire = (s, d) if s and d else None
        tem = [(1, 3), (3, 5), (7, 3)]
        ed.MATRICE = ([paire] if paire else [(1, 5)]) + [p for p in tem if p != paire]
        print(f"\n=== {cid} ({cat}) : {demande} ===", flush=True)
        try:
            row = ed.one_case(cid, cat, demande, paire, baseline)
        except Exception as e:
            print(f"  ERREUR : {e}")
            row = {"cas": cid, "categorie": cat, "demande": demande, "echec": f"ERREUR : {e}"}
        rows.append(row)
        print("  type :", row.get("type"), "| bloquant :", row.get("bloquant"), "| commutateur :", row.get("device"),
              "| attendu :", ed.expected_switch(s) if s else "-", "| placement_ok :", row.get("placement_ok"),
              "| annulée :", row.get("annulee"), "| échec :", row.get("echec"))
        print("  pings avant :", row.get("avant"))
        print("  pings après :", row.get("apres"))
        print("  normal après nettoyage :", row.get("reseau_normal_apres_nettoyage"), flush=True)
    ed.nettoyer(baseline)
    cols = ["cas", "categorie", "demande", "type", "bloquant", "device", "macs", "statut_onos", "echec",
            "conflit", "annulee", "placement_ok", "avant", "apres", "reseau_normal_apres_nettoyage", "temps_total_s"]
    with open("resultats_demandes2.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print("\nTerminé : resultats_demandes2.csv")


if __name__ == "__main__":
    main()
