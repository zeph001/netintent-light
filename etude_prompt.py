#!/usr/bin/env python3
"""
etude_prompt.py : le prompt qui affiche la topologie lue dans ONOS corrige-t-il le placement ?

Utilise netintent_light.py (v8) sans le modifier : le prompt est complété ici, en mémoire.
Pour chaque demande de blocage, le script envoie au modèle (1) le prompt d'origine puis (2) le
même prompt, complété par la liste « hôte : switch, port » lue dans ONOS (/hosts).
Il relève le commutateur proposé AVANT toute correction par le code, et le compare au bon.
Aucune règle n'est installée dans le réseau.

À lancer dans la VM ONOS, Mininet démarré (pingall à 0 %), Ollama actif :
    python3 etude_prompt.py
Résultats : resultats_prompt.csv
Partie 1 : les 10 demandes de blocage du chapitre 4.
Partie 2 : 10 formulations plus libres, sur d'autres paires d'hôtes.
"""
import contextlib, csv, io, time
import netintent_light as nl

ORIGINAL = nl.build_prompt


def mac(n):
    return f"00:00:00:00:{(n + 1) // 2:02d}:{1 if n % 2 else 2:02d}"


def attendu(n):
    return f"of:{(n + 1) // 2:016d}"


def topologie():
    lignes = []
    for h in sorted(nl.get_all_hosts(), key=lambda h: h.get("mac", "")):
        loc = (h.get("locations") or [{}])[0]
        lignes.append(f"- {h['mac']} : {loc.get('elementId')}, port {loc.get('port')}")
    return ("Topologie réelle lue dans ONOS (hôte : switch, port) :\n" + "\n".join(lignes) +
            "\nPour un blocage, le deviceId est celui du switch où est connecté l'hôte SOURCE "
            "(celui qui envoie) : prends-le dans cette liste, jamais dans les exemples.\n\n")


def prompt_v2(user_intent, n_context, correction_feedback=None):
    base = ORIGINAL(user_intent, n_context, correction_feedback)
    i = base.rfind("Intention à traduire :")
    return base[:i] + prompt_v2.topo + base[i:]


def propose(demande):
    """Retourne (type, device proposé, traitement vide ?, JSON valide au 1er essai, secondes)."""
    buf = io.StringIO()
    t0 = time.time()
    try:
        with contextlib.redirect_stdout(buf):
            r = nl.translate_intent(demande)
    except Exception:
        return "ECHEC", None, None, False, round(time.time() - t0, 1)
    premier = "essai=1] OK" in buf.getvalue()
    typ = r.get("type")
    dev = r.get("deviceId") or (r.get("ingressPoint") or {}).get("device")
    vide = (r.get("treatment") or {}).get("instructions") == []
    return typ, dev, vide, premier, round(time.time() - t0, 1)


PAIRES_1 = [(1, 5), (3, 7), (5, 2), (7, 4), (2, 8), (6, 3), (4, 1), (8, 5), (1, 2), (7, 8)]
FORMULATIONS = [
    ((3, 6), "Je veux que {s} ne puisse plus parler à {d}."),
    ((5, 1), "Coupe la communication de {s} vers {d}."),
    ((7, 2), "Empêche la machine {s} d'envoyer du trafic à {d}."),
    ((2, 5), "Interdis à {s} de joindre {d}."),
    ((4, 8), "Block all traffic from {s} to {d}."),
    ((6, 1), "Stoppe les échanges entre {s} et {d}, s'il te plaît."),
    ((8, 3), "{s} ne doit plus pouvoir contacter {d}."),
    ((1, 7), "Isole {s} de {d}."),
    ((5, 8), "Fais en sorte que les paquets de {s} vers {d} soient rejetés."),
    ((2, 4), "Pour des raisons de sécurité, ferme l'accès de {s} à {d}."),
]


def main():
    prompt_v2.topo = topologie()
    print(prompt_v2.topo)
    demandes = []
    for s, d in PAIRES_1:
        demandes.append((1, s, d, f"Bloque toute communication entre l'hôte {mac(s)} et l'hôte {mac(d)}"))
    for (s, d), f in FORMULATIONS:
        demandes.append((2, s, d, f.format(s=mac(s), d=mac(d))))
    lignes = []
    for partie, s, d, texte in demandes:
        for nom, fonction in (("origine", ORIGINAL), ("topologie", prompt_v2)):
            nl.build_prompt = fonction
            typ, dev, vide, premier, sec = propose(texte)
            juste = dev == attendu(s) and typ in ("FlowRule", "PointToPointIntent") and bool(vide)
            lignes.append({"partie": partie, "prompt": nom, "source": f"h{s}", "dest": f"h{d}",
                           "demande": texte, "type": typ, "switch_propose": dev,
                           "switch_attendu": attendu(s), "juste": juste,
                           "json_1er_essai": premier, "secondes": sec})
            print(f"P{partie} h{s}->h{d} [{nom}] : {typ} {dev} (attendu {attendu(s)}) "
                  f"{'JUSTE' if juste else 'FAUX'} {sec}s", flush=True)
    nl.build_prompt = ORIGINAL
    with open("resultats_prompt.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(lignes[0]))
        w.writeheader()
        w.writerows(lignes)
    for partie in (1, 2):
        for nom in ("origine", "topologie"):
            sel = [l for l in lignes if l["partie"] == partie and l["prompt"] == nom]
            print(f"Partie {partie}, prompt {nom} : {sum(l['juste'] for l in sel)}/{len(sel)} justes")
    print("Terminé : resultats_prompt.csv")


if __name__ == "__main__":
    main()
