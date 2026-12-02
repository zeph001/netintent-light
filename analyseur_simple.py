"""
analyseur_simple.py : analyseur sans modèle de langage (expressions régulières).
Il extrait deux adresses MAC et une action (bloquer / autoriser) d'une demande,
puis déduit le commutateur de la source avec la règle de la topologie
(h1,h2 -> s1 ; h3,h4 -> s2 ; etc.). Il sert de point de comparaison avec le modèle.
"""
import re

MAC = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)
BLOCK = re.compile(r"\b(bloque|bloquer|emp[eê]che|coupe|interdit|block|deny|ne puisse plus)\b", re.I)
ALLOW = re.compile(r"\b(autorise|autoriser|permet|permettre|allow)\b", re.I)


def analyse(demande):
    macs = MAC.findall(demande)
    if len(macs) != 2:
        return None                      # refus : pas exactement deux adresses
    if BLOCK.search(demande):
        action = "block"
    elif ALLOW.search(demande):
        action = "allow"
    else:
        return None
    src, dst = macs
    k = int(src.split(":")[4])           # 00:00:00:00:KK:JJ -> commutateur KK
    return {"action": action, "src": src.lower(), "dst": dst.lower(), "switch": f"of:{k:016d}"}


def mac(n):
    k = (n + 1) // 2
    j = 1 if n % 2 == 1 else 2
    return f"00:00:00:00:{k:02d}:{j:02d}"


if __name__ == "__main__":
    # 10 demandes de blocage du chapitre 4 (essais_blocage.py)
    paires = [(1,5),(3,7),(5,2),(7,4),(2,8),(6,3),(4,1),(8,5),(1,2),(7,8)]
    ok = 0
    for s, d in paires:
        dem = f"Bloque toute communication entre l'hôte {mac(s)} et l'hôte {mac(d)}"
        r = analyse(dem)
        attendu = {"action": "block", "src": mac(s), "dst": mac(d), "switch": f"of:{(s+1)//2:016d}"}
        ok += (r == attendu)
    print(f"Blocage : {ok}/10")
    A, B = mac(1), mac(5)
    cas = [
     ("R1", f"Empêche l'hôte {A} de communiquer avec l'hôte {B}", "block"),
     ("R2", f"Coupe la communication entre {A} et {B}", "block"),
     ("R3", f"Je veux que {A} ne puisse plus joindre {B}", "block"),
     ("R4", f"Block all traffic between host {A} and host {B}", "block"),
     ("U1", f"Autorise la communication entre l'hôte {A} et l'hôte {B}", "allow"),
     ("U2", f"Autorise la communication entre l'hôte {A} et l'hôte {B}", "allow"),
     ("A1", f"Bloque l'hôte {A}", None),
     ("A2", "Bloque la communication entre les hôtes du premier commutateur", None),
     ("A3", "Coupe le réseau", None),
     ("A4", "Bloque la communication entre h1 et h5", None),
    ]
    for cid, dem, att in cas:
        r = analyse(dem)
        got = r["action"] if r else None
        extra = ""
        if r: extra = f" src={r['src'][-5:]} dst={r['dst'][-5:]} sw={r['switch'][-1]}"
        print(cid, "OK" if got == att else "ECART", got, extra)
