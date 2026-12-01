"""
netintent_light.py (v8 — conflits détectés par le code ; garde-fous : adresses inconnues, hôte unique, autorisation d'une paire bloquée ; fenêtre de mesure de la supervision portée de 5 à 10 s)
------------------------------------------------------
Intégration légère ONOS + Ollama (llama3.2), inspirée de la méthodologie
NetIntent (Hossain & Aljoby, IEEE OJ-COMS 2025, https://arxiv.org/abs/2507.14398).

Découverte importante (v5) : le PointToPointIntent d'ONOS calcule un chemin
et installe du forwarding même avec un "treatment" vide -- il n'interprète
PAS un treatment vide comme "bloquer". Pour un vrai blocage, il faut
installer une FlowRule directement sur le switch d'entrée (le premier saut
côté hôte source), qui elle respecte bien un treatment vide comme un drop.
Donc : tout blocage (treatment vide) est désormais forcé en FlowRule sur
le switch source, que les deux hôtes soient sur le même switch ou non.
"""

import json
import os
import re
import sys
import time
import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2"

ONOS_URL = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")

MAX_CONTEXT_EXAMPLES = 9
CONTEXT_STEP = 3
MAX_RETRIES_PER_STEP = 2

ONOS_SCHEMA_INSTRUCTIONS = """Tu traduis une intention réseau en langage naturel vers un JSON
d'intent/règle ONOS. Réponds UNIQUEMENT avec du JSON valide,
sans aucun texte, commentaire ou balise markdown autour.

Trois formats de sortie possibles :

1. HostToHostIntent — autoriser une communication directe entre deux hôtes :
{
  "type": "HostToHostIntent",
  "appId": "org.onosproject.cli",
  "priority": <entier 0-65535>,
  "one": "<MAC hôte 1>/-1",
  "two": "<MAC hôte 2>/-1"
}

2. PointToPointIntent — à utiliser quand les deux hôtes concernés sont
   rattachés à des SWITCHES DIFFÉRENTS (deviceId différent) :
{
  "type": "PointToPointIntent",
  "appId": "org.onosproject.cli",
  "priority": <entier>,
  "ingressPoint": {"device": "<deviceId du switch de l'hôte source>", "port": "<port>"},
  "egressPoint": {"device": "<deviceId du switch de l'hôte destination>", "port": "<port>"},
  "selector": {"criteria": [ ... ]},
  "treatment": {"instructions": [ ... ]}
}

3. FlowRule — à utiliser UNIQUEMENT quand les deux hôtes sont rattachés au
   MÊME switch ET au MÊME port (deviceId et port strictement identiques) :
{
  "type": "FlowRule",
  "deviceId": "<deviceId>",
  "priority": <entier>,
  "timeout": 0,
  "isPermanent": true,
  "selector": {"criteria": [ ... ]},
  "treatment": {"instructions": [ ... ]}
}

RÈGLE CRITIQUE SUR LES DEVICE ID ET PORTS :
- N'utilise JAMAIS un deviceId ou un port recopié d'un exemple si l'intention
  à traduire mentionne un deviceId/port différent, ou ne mentionne aucun
  device précis. Le deviceId/port doivent TOUJOURS correspondre exactement
  à ce que l'intention décrit, jamais à un exemple précédent.
- Si l'intention ne précise aucun switch/deviceId explicitement, et que tu
  ne connais pas la topologie réelle, utilise HostToHostIntent (qui ne
  nécessite pas de deviceId) plutôt que d'inventer ou copier un deviceId.

Règles importantes :
- Pour BLOQUER du trafic : "treatment.instructions" doit être une liste VIDE ([]).
- HostToHostIntent ne peut JAMAIS bloquer du trafic.
- Si tu ne connais pas d'adresse IP, utilise ETH_SRC / ETH_DST (champ "mac").
- N'invente jamais de champ absent des schémas ci-dessus, ni de type inconnu.
"""

FEW_SHOT_EXAMPLES = [
    {
        "intent": "Autorise la communication directe entre l'hôte 00:00:00:00:00:01 et l'hôte 00:00:00:00:00:02.",
        "json": {
            "type": "HostToHostIntent",
            "appId": "org.onosproject.cli",
            "priority": 50,
            "one": "00:00:00:00:00:01/-1",
            "two": "00:00:00:00:00:02/-1",
        },
    },
    {
        "intent": "Bloque toute communication entre l'hôte AA:AA:AA:AA:AA:01, connecté au port 1 du switch of:0000000000000001, et l'hôte BB:BB:BB:BB:BB:02, connecté au port 1 du switch of:0000000000000002.",
        "json": {
            "type": "FlowRule",
            "deviceId": "of:0000000000000001",
            "priority": 60,
            "timeout": 0,
            "isPermanent": True,
            "selector": {
                "criteria": [
                    {"type": "ETH_SRC", "mac": "AA:AA:AA:AA:AA:01"},
                    {"type": "ETH_DST", "mac": "BB:BB:BB:BB:BB:02"},
                ]
            },
            "treatment": {"instructions": []},
        },
    },
    {
        "intent": "Bloque toute communication entre l'hôte 52:54:00:35:BE:E5 et l'hôte 52:54:00:20:C3:37, tous deux connectés sur le port 1 du switch of:00004e3a6a8d5747.",
        "json": {
            "type": "FlowRule",
            "deviceId": "of:00004e3a6a8d5747",
            "priority": 60,
            "timeout": 0,
            "isPermanent": True,
            "selector": {
                "criteria": [
                    {"type": "ETH_SRC", "mac": "52:54:00:35:BE:E5"},
                    {"type": "ETH_DST", "mac": "52:54:00:20:C3:37"},
                ]
            },
            "treatment": {"instructions": []},
        },
    },
]

CONFLICT_PROMPT = """Tu dois déterminer si deux règles réseau ONOS entrent en conflit direct.
Base ta décision UNIQUEMENT sur le contenu JSON fourni, sans supposer d'intention.

Un conflit existe SEULEMENT SI :
1. Les deux règles peuvent s'appliquer aux mêmes paquets (mêmes critères de
   sélection qui se recoupent : mêmes adresses MAC/IP, même port d'entrée,
   ou l'une des deux ne précise pas de critère et s'applique donc à tout).
2. ET leurs actions se contredisent (l'une transmet/autorise le trafic
   pendant que l'autre le bloque, ou elles transmettent vers des ports
   de sortie différents).

La priorité n'entre PAS en compte pour dire s'il y a conflit.

Réponds STRICTEMENT en JSON, sans aucun texte autour :
{"conflict_status": <0 ou 1>, "conflict_explanation": "<explication brève ou vide>"}
"""


def get_all_hosts():
    resp = requests.get(f"{ONOS_URL}/hosts", auth=ONOS_AUTH, timeout=15)
    resp.raise_for_status()
    return resp.json().get("hosts", [])


def find_host_location(mac, hosts):
    mac_norm = mac.upper()
    for h in hosts:
        if h.get("mac", "").upper() == mac_norm:
            locations = h.get("locations", [])
            if locations:
                return locations[0].get("elementId"), locations[0].get("port")
    return None, None


def extract_macs_from_selector(selector):
    src, dst = None, None
    for crit in selector.get("criteria", []):
        if crit.get("type") == "ETH_SRC":
            src = crit.get("mac")
        elif crit.get("type") == "ETH_DST":
            dst = crit.get("mac")
    return src, dst


def is_block_rule(result_json):
    """Une règle est un blocage si son treatment n'a aucune instruction."""
    instructions = result_json.get("treatment", {}).get("instructions", None)
    return instructions is not None and len(instructions) == 0


def correct_device_ids(result_json):
    t = result_json.get("type")
    messages = []

    if t not in ("PointToPointIntent", "FlowRule"):
        return result_json, messages

    try:
        hosts = get_all_hosts()
    except requests.exceptions.RequestException as e:
        messages.append(f"Impossible de récupérer /hosts pour vérification ({e}). "
                         f"Le deviceId généré par le modèle n'a pas été vérifié.")
        return result_json, messages

    selector = result_json.get("selector", {})
    src_mac, dst_mac = extract_macs_from_selector(selector)

    if not src_mac or not dst_mac:
        messages.append("Pas d'adresses ETH_SRC/ETH_DST dans le selector : "
                         "vérification automatique du deviceId ignorée.")
        return result_json, messages

    src_dev, src_port = find_host_location(src_mac, hosts)
    dst_dev, dst_port = find_host_location(dst_mac, hosts)

    if not src_dev or not dst_dev:
        messages.append(f"Hôte(s) introuvable(s) dans /hosts (src={src_mac} -> {src_dev}, "
                         f"dst={dst_mac} -> {dst_dev}). Vérification automatique ignorée.")
        return result_json, messages

    treatment = result_json.get("treatment", {"instructions": []})
    priority = result_json.get("priority", 60)

    # --- Cas 1 : c'est un BLOCAGE -> toujours une FlowRule sur le switch
    # d'entrée (côté source). Un PointToPointIntent avec treatment vide
    # n'est PAS interprété comme un drop par ONOS : il calcule quand même
    # un chemin et installe du forwarding. Seule une FlowRule directe sur
    # le switch respecte un treatment vide comme un vrai blocage.
    if is_block_rule(result_json):
        already_correct = (
            t == "FlowRule"
            and result_json.get("deviceId") == src_dev
        )
        if not already_correct:
            messages.append(
                f"Règle de BLOCAGE détectée : installation forcée en FlowRule "
                f"sur le switch d'entrée {src_dev} (côté hôte source {src_mac}), "
                f"quel que soit le device proposé initialement par le modèle "
                f"({result_json.get('deviceId') or 'PointToPointIntent'}). "
                f"Raison : un PointToPointIntent avec treatment vide installe "
                f"quand même du forwarding dans ONOS, il ne bloque pas réellement."
            )
        result_json = {
            "type": "FlowRule",
            "deviceId": src_dev,
            "priority": priority,
            "timeout": 0,
            "isPermanent": True,
            "selector": selector,
            "treatment": {"instructions": []},
        }
        return result_json, messages

    # --- Cas 2 : ce n'est PAS un blocage (treatment avec des instructions)
    # -> logique habituelle FlowRule (même switch) vs PointToPointIntent
    if t == "FlowRule":
        if src_dev != dst_dev:
            messages.append(f"Incohérence détectée : le modèle a proposé FlowRule sur "
                             f"{result_json.get('deviceId')}, mais les hôtes sont en réalité "
                             f"sur des switches différents ({src_dev} / {dst_dev}). "
                             f"Passage automatique en PointToPointIntent.")
            result_json = {
                "type": "PointToPointIntent",
                "appId": "org.onosproject.cli",
                "priority": priority,
                "ingressPoint": {"device": src_dev, "port": src_port},
                "egressPoint": {"device": dst_dev, "port": dst_port},
                "selector": selector,
                "treatment": treatment,
            }
        elif result_json.get("deviceId") != src_dev:
            messages.append(f"deviceId corrigé automatiquement : "
                             f"{result_json.get('deviceId')} -> {src_dev} "
                             f"(d'après la vraie localisation des hôtes).")
            result_json["deviceId"] = src_dev

    elif t == "PointToPointIntent":
        ip = result_json.get("ingressPoint", {})
        ep = result_json.get("egressPoint", {})
        if src_dev == dst_dev:
            messages.append(f"Incohérence détectée : les hôtes sont en réalité sur le même "
                             f"switch/port ({src_dev}/{src_port}). Passage automatique en FlowRule.")
            result_json = {
                "type": "FlowRule",
                "deviceId": src_dev,
                "priority": priority,
                "timeout": 0,
                "isPermanent": True,
                "selector": selector,
                "treatment": treatment,
            }
        elif ip.get("device") != src_dev or ep.get("device") != dst_dev:
            messages.append(f"ingressPoint/egressPoint corrigés automatiquement d'après "
                             f"la vraie localisation des hôtes.")
            result_json["ingressPoint"] = {"device": src_dev, "port": src_port}
            result_json["egressPoint"] = {"device": dst_dev, "port": dst_port}

    return result_json, messages


def get_existing_flows(device_id):
    try:
        resp = requests.get(f"{ONOS_URL}/flows/{device_id}", auth=ONOS_AUTH, timeout=15)
        resp.raise_for_status()
    except requests.exceptions.RequestException as e:
        print(f"(Avertissement : impossible de lire les règles existantes sur {device_id} : {e})")
        return []
    flows = resp.json().get("flows", [])
    return [f for f in flows if f.get("appId") not in ("org.onosproject.core",)]


def run_llm_conflict(existing_flow, new_flow):
    prompt = (
        f"{CONFLICT_PROMPT}\n\n"
        f"Règle existante :\n{json.dumps(existing_flow, indent=2)}\n\n"
        f"Nouvelle règle proposée :\n{json.dumps(new_flow, indent=2)}"
    )
    raw = call_ollama(prompt, temperature=0.3, force_json=True)
    parsed = extract_json(raw)
    if parsed is None or "conflict_status" not in parsed:
        return None
    return parsed


# ---------------------------------------------------------------------------
# Détection des conflits par le code (v6)
# On compare les critères de correspondance, les actions et les priorités,
# puis on classe : doublon, contradiction, règle masquée.
# Le modèle n'est plus appelé (sauf si CONFLITS_LLM=1, pour comparaison).
# ---------------------------------------------------------------------------

def _norm_value(v):
    return v.upper() if isinstance(v, str) else v


def selector_criteria(selector):
    """Critères d'une règle sous forme de dictionnaire {type: valeur}."""
    crit = {}
    for c in (selector or {}).get("criteria", []):
        t = c.get("type")
        rest = tuple(sorted((k, str(_norm_value(v))) for k, v in c.items() if k != "type"))
        crit[t] = rest
    return crit


def treatment_action(treatment):
    """'DROP' si aucune instruction, sinon l'ensemble des instructions."""
    ins = [i for i in (treatment or {}).get("instructions", []) if i.get("type") != "NOACTION"]
    if not ins:
        return "DROP"
    return frozenset(
        (i.get("type"), tuple(sorted((k, str(_norm_value(v))) for k, v in i.items() if k != "type")))
        for i in ins)


def describe_action(action):
    if action == "DROP":
        return "blocage (aucune action)"
    parts = []
    for t, rest in sorted(action, key=lambda x: str(x)):
        parts.append(t + (" " + ",".join(f"{k}={v}" for k, v in rest) if rest else ""))
    return " + ".join(parts)


def describe_criteria(crit):
    if not crit:
        return "tout le trafic"
    return ", ".join(f"{t}=" + "/".join(v for _, v in rest) for t, rest in sorted(crit.items()))


def classify_conflict(existing, new):
    """Compare une règle existante et la nouvelle.
    Retourne None (pas de conflit) ou un dictionnaire {type, detail}."""
    ce = selector_criteria(existing.get("selector"))
    cn = selector_criteria(new.get("selector"))
    # Disjointes : un même champ avec deux valeurs différentes
    for t in set(ce) & set(cn):
        if ce[t] != cn[t]:
            return None
    pe = int(existing.get("priority", 0))
    pn = int(new.get("priority", 0))
    ae = treatment_action(existing.get("treatment"))
    an = treatment_action(new.get("treatment"))
    identiques = (ce == cn)
    existante_couvre_nouvelle = all(t in cn and cn[t] == v for t, v in ce.items())

    if ae == an:
        if identiques:
            return {"type": "doublon",
                    "detail": "mêmes critères et même action"
                              + ("" if pe == pn else f" (priorités {pe} et {pn})")}
        return None
    # actions différentes, trafic en commun
    if pe == pn:
        return {"type": "contradiction",
                "detail": f"trafic en commun, actions opposées, même priorité ({pe}) : "
                          f"le résultat dépend de l'ordre d'installation"}
    if pe > pn:
        if existante_couvre_nouvelle:
            return {"type": "règle masquée",
                    "detail": f"la règle existante (priorité {pe}) couvre tout le trafic de la nouvelle "
                              f"(priorité {pn}) : la nouvelle ne sera jamais appliquée"}
        return {"type": "règle partiellement masquée",
                "detail": f"la règle existante (priorité {pe}) l'emporte sur la nouvelle "
                          f"(priorité {pn}) pour le trafic en commun"}
    return None  # la nouvelle règle est prioritaire : c'est le comportement voulu


def check_conflicts(device_id, new_flow_json):
    """Retourne (conflits, nombre_de_règles_examinées)."""
    existing_flows = get_existing_flows(device_id)
    conflicts_found = []
    use_llm = os.environ.get("CONFLITS_LLM") == "1"
    for existing in existing_flows:
        if use_llm:
            result = run_llm_conflict(existing, new_flow_json)
            if result is not None and result.get("conflict_status") == 1:
                conflicts_found.append({
                    "existing_flow": existing, "type": "avis du modèle",
                    "explanation": result.get("conflict_explanation", "")})
            continue
        c = classify_conflict(existing, new_flow_json)
        if c:
            conflicts_found.append({
                "existing_flow": existing, "type": c["type"], "explanation": c["detail"]})
    return conflicts_found, len(existing_flows)


def print_conflict(c, n):
    e = c["existing_flow"]
    print(f"  {n}. Type : {c['type']}")
    print(f"     Règle existante : priorité {e.get('priority')}, "
          f"critères [{describe_criteria(selector_criteria(e.get('selector')))}], "
          f"action [{describe_action(treatment_action(e.get('treatment')))}], "
          f"application {e.get('appId')}")
    print(f"     Explication : {c['explanation']}")



# ---------------------------------------------------------------------------
# Garde-fous avant installation (v7)
# Le code vérifie ce que le modèle propose, avant d'envoyer quoi que ce soit à ONOS.
# ---------------------------------------------------------------------------

SRC_TYPES = ("ETH_SRC", "IPV4_SRC")
DST_TYPES = ("ETH_DST", "IPV4_DST")


def macs_of_rule(rj):
    macs = []
    for c in rj.get("selector", {}).get("criteria", []):
        if c.get("mac"):
            macs.append(c["mac"].upper())
    for k in ("one", "two"):
        if rj.get(k):
            macs.append(rj[k].split("/")[0].upper())
    return macs


def existing_block_between(mac1, mac2, hosts):
    """Règles de blocage déjà installées entre deux hôtes (dans un sens ou dans l'autre)."""
    found = []
    for mac in (mac1, mac2):
        dev, _ = find_host_location(mac, hosts)
        if not dev:
            continue
        for f in get_existing_flows(dev):
            instr = [i for i in f.get("treatment", {}).get("instructions", []) if i.get("type") != "NOACTION"]
            if instr:
                continue
            crit = selector_criteria(f.get("selector"))
            vals = {v[0][1] for t, v in crit.items() if t in ("ETH_SRC", "ETH_DST") and v}
            if {mac1.upper(), mac2.upper()} <= vals:
                found.append((dev, f.get("priority")))
    return sorted(set(found))


def ask(question):
    return input(question).strip().lower() == "o"


def check_before_install(result_json):
    """Retourne True si l'installation peut continuer."""
    macs = macs_of_rule(result_json)
    try:
        hosts = get_all_hosts()
    except requests.exceptions.RequestException as e:
        print(f"\n(Avertissement : impossible de lire /hosts, adresses non vérifiées : {e})")
        return True

    # 1. Adresses inconnues d'ONOS : on n'installe rien.
    known = {h.get("mac", "").upper() for h in hosts}
    unknown = [m for m in macs if m not in known]
    if unknown:
        print("\n⛔ Adresse(s) inconnue(s) d'ONOS : " + ", ".join(unknown))
        print("   Le modèle a probablement recopié ou inventé ces adresses. Aucune règle n'est installée.")
        print("   Reformulez la demande avec les adresses MAC de deux hôtes existants.")
        return False

    # 2. Blocage qui ne précise pas à la fois une source et une destination.
    t = result_json.get("type")
    if t in ("FlowRule", "PointToPointIntent") and is_block_rule(result_json):
        types = {c.get("type") for c in result_json.get("selector", {}).get("criteria", [])}
        has_src = any(x in types for x in SRC_TYPES)
        has_dst = any(x in types for x in DST_TYPES)
        if not (has_src and has_dst):
            print("\n⚠️  La demande ne précise pas à la fois une source et une destination.")
            print("   La règle bloquerait tout le trafic " +
                  ("provenant" if has_src else "à destination" if has_dst else "de ce commutateur") +
                  (" de cet hôte." if (has_src or has_dst) else "."))
            if not ask("Installer quand même cette règle ? (o/n) : "):
                print("Installation annulée : demande trop imprécise.")
                return False

    # 3. Autorisation d'une paire déjà bloquée : l'autorisation ne supprime pas le blocage.
    if t == "HostToHostIntent" and len(macs) == 2:
        blocks = existing_block_between(macs[0], macs[1], hosts)
        if blocks:
            print("\n⚠️  Une règle de blocage existe déjà entre ces deux hôtes : " +
                  ", ".join(f"{d} (priorité {p})" for d, p in blocks))
            print("   Cette autorisation ne la supprime pas : le trafic resterait bloqué.")
            print(f'   Pour lever le blocage : python3 netintent_light.py --unblock "Débloque {macs[0]} et {macs[1]}"')
            if not ask("Installer quand même l'intent d'autorisation ? (o/n) : "):
                print("Installation annulée : le blocage existant n'est pas levé.")
                return False
    return True


def build_prompt(user_intent, n_context, correction_feedback=None):
    examples = FEW_SHOT_EXAMPLES[:n_context]
    examples_text = "\n\n".join(
        f"Intention : {ex['intent']}\nJSON attendu :\n{json.dumps(ex['json'], indent=2)}"
        for ex in examples
    )
    prompt = f"{ONOS_SCHEMA_INSTRUCTIONS}\n\nExemples :\n\n{examples_text}\n\n"
    if correction_feedback:
        prompt += (
            f"\nTa réponse précédente était invalide : {correction_feedback}\n"
            f"Corrige et régénère un JSON valide.\n\n"
        )
    prompt += f"Intention à traduire : {user_intent}\nJSON :"
    return prompt


def call_ollama(prompt, temperature=0.6, top_p=0.3, force_json=False):
    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": temperature, "top_p": top_p},
    }
    if force_json:
        payload["format"] = "json"
    resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
    resp.raise_for_status()
    return resp.json()["response"]


def extract_json(raw_text):
    match = re.search(r"\{.*\}", raw_text, re.DOTALL)
    if not match:
        return None
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError:
        return None


def validate_onos_intent(obj):
    if obj is None:
        return False, "Aucun JSON valide n'a pu être extrait de la réponse."
    if "type" not in obj:
        return False, "Champ 'type' manquant."

    t = obj["type"]
    if t not in ("HostToHostIntent", "PointToPointIntent", "FlowRule"):
        return False, f"Type inconnu : {t}."

    if t == "HostToHostIntent":
        for field in ("appId", "priority", "one", "two"):
            if field not in obj:
                return False, f"HostToHostIntent : champ requis manquant : '{field}'."

    if t == "PointToPointIntent":
        for field in ("appId", "priority", "ingressPoint", "egressPoint", "selector", "treatment"):
            if field not in obj:
                return False, f"PointToPointIntent : champ requis manquant : '{field}'."
        ip = obj.get("ingressPoint", {})
        ep = obj.get("egressPoint", {})
        if ip.get("device") == ep.get("device") and ip.get("port") == ep.get("port"):
            return False, (
                "PointToPointIntent invalide : ingress et egress sont identiques. "
                "Utilise FlowRule à la place dans ce cas."
            )

    if t == "FlowRule":
        for field in ("deviceId", "priority", "selector", "treatment"):
            if field not in obj:
                return False, f"FlowRule : champ requis manquant : '{field}'."

    return True, ""


def translate_intent(user_intent):
    n_context = min(3, len(FEW_SHOT_EXAMPLES))
    feedback = None
    while n_context <= MAX_CONTEXT_EXAMPLES:
        for attempt in range(MAX_RETRIES_PER_STEP):
            prompt = build_prompt(user_intent, n_context, feedback)
            raw = call_ollama(prompt)
            candidate = extract_json(raw)
            valid, error = validate_onos_intent(candidate)
            print(f"[contexte={n_context}, essai={attempt+1}] "
                  f"{'OK' if valid else 'échec: ' + error}")
            if valid:
                return candidate
            feedback = error
        n_context = min(n_context + CONTEXT_STEP, len(FEW_SHOT_EXAMPLES))
        if n_context > MAX_CONTEXT_EXAMPLES:
            break
    raise RuntimeError(f"Échec de traduction. Dernière erreur : {feedback}")


def get_device_id_for_check(result_json):
    t = result_json.get("type")
    if t == "FlowRule":
        return result_json.get("deviceId")
    if t == "PointToPointIntent":
        ip_dev = result_json.get("ingressPoint", {}).get("device")
        ep_dev = result_json.get("egressPoint", {}).get("device")
        if ip_dev == ep_dev:
            return ip_dev
        return None
    return None


def push_intent_to_onos(result_json):
    t = result_json.get("type")
    if t == "FlowRule":
        device_id = result_json["deviceId"]
        payload = {k: v for k, v in result_json.items() if k != "type"}
        resp = requests.post(
            f"{ONOS_URL}/flows/{device_id}",
            json=payload, auth=ONOS_AUTH,
            headers={"Content-Type": "application/json"}, timeout=15,
        )
        return resp
    resp = requests.post(
        f"{ONOS_URL}/intents",
        json=result_json, auth=ONOS_AUTH,
        headers={"Content-Type": "application/json"}, timeout=15,
    )
    return resp


# ---------------------------------------------------------------------------
# Mode statistiques / analyse (--stats)
# ---------------------------------------------------------------------------

STATS_ANALYSIS_PROMPT = """Tu es un assistant réseau qui analyse l'état actuel d'un
réseau SDN piloté par ONOS et fournit un résumé clair et concis en français,
destiné à un opérateur humain. Base-toi UNIQUEMENT sur les données JSON fournies,
n'invente aucune information absente.

Dans ton résumé, mentionne :
- le nombre de switches actifs et leur état
- le nombre d'hôtes détectés
- les règles de blocage actives (s'il y en a), avec les adresses concernées
- toute anomalie visible (erreurs de port, règle sans effet, etc.)
- une remarque finale si quelque chose te semble notable ou à surveiller

Reste concis (5-8 phrases). Réponds uniquement en texte simple, pas de JSON,
pas de markdown, pas de listes à puces.
"""


def gather_network_snapshot():
    """Récupère un instantané condensé de l'état du réseau depuis ONOS."""
    snapshot = {"devices": [], "hosts": [], "block_rules": []}

    try:
        devices = requests.get(f"{ONOS_URL}/devices", auth=ONOS_AUTH, timeout=15).json().get("devices", [])
        snapshot["devices"] = [
            {"id": d["id"], "available": d["available"], "role": d.get("role")}
            for d in devices
        ]
    except requests.exceptions.RequestException as e:
        snapshot["devices_error"] = str(e)

    try:
        hosts = requests.get(f"{ONOS_URL}/hosts", auth=ONOS_AUTH, timeout=15).json().get("hosts", [])
        snapshot["hosts"] = [
            {"mac": h["mac"], "ip": h.get("ipAddresses", []), "device": h["locations"][0]["elementId"]}
            for h in hosts if h.get("locations")
        ]
    except requests.exceptions.RequestException as e:
        snapshot["hosts_error"] = str(e)

    # Cherche les règles de blocage (treatment vide) sur chaque device connu
    for dev in snapshot["devices"]:
        dev_id = dev["id"]
        try:
            flows = requests.get(f"{ONOS_URL}/flows/{dev_id}", auth=ONOS_AUTH, timeout=15).json().get("flows", [])
        except requests.exceptions.RequestException:
            continue
        for f in flows:
            instructions = f.get("treatment", {}).get("instructions", None)
            is_empty = instructions is not None and len(instructions) == 0
            is_noaction = (instructions is not None and len(instructions) == 1
                           and instructions[0].get("type") == "NOACTION")
            if (is_empty or is_noaction) and f.get("appId") != "org.onosproject.core":
                criteria = f.get("selector", {}).get("criteria", [])
                macs = {c.get("type"): c.get("mac") for c in criteria if c.get("type") in ("ETH_SRC", "ETH_DST")}
                snapshot["block_rules"].append({
                    "device": dev_id,
                    "src": macs.get("ETH_SRC"),
                    "dst": macs.get("ETH_DST"),
                    "packets_matched": f.get("packets", 0),
                    "state": f.get("state"),
                })

    return snapshot


def run_network_analysis():
    print("Récupération de l'état actuel du réseau...")
    snapshot = gather_network_snapshot()
    print(f"\nInstantané collecté : {len(snapshot['devices'])} switch(es), "
          f"{len(snapshot['hosts'])} hôte(s), {len(snapshot['block_rules'])} règle(s) de blocage.\n")

    prompt = f"{STATS_ANALYSIS_PROMPT}\n\nDonnées réseau (JSON) :\n{json.dumps(snapshot, indent=2)}\n\nRésumé :"

    print("Génération de l'analyse par le modèle...\n")
    start = time.time()
    analysis = call_ollama(prompt, temperature=0.4)
    elapsed = time.time() - start

    print(f"--- Analyse du réseau (générée en {elapsed:.1f}s) ---\n")
    print(analysis.strip())
    print()


# ---------------------------------------------------------------------------
# Mode "liens bloqués" (--find-blocked) et déblocage (--unblock "<phrase>")
# ---------------------------------------------------------------------------

def find_blocked_links():
    """Croise les règles de blocage avec les vrais hôtes connus (calcul
    Python fiable, pas de résumé libre par le modèle) puis demande au
    modèle de reformuler ça en une phrase claire -- tâche plus simple et
    donc plus fiable qu'un résumé libre sur toutes les données réseau."""
    hosts = get_all_hosts()
    mac_to_ip = {h["mac"].upper(): (h.get("ipAddresses") or ["?"])[0] for h in hosts}

    devices = requests.get(f"{ONOS_URL}/devices", auth=ONOS_AUTH, timeout=15).json().get("devices", [])
    links = []
    for d in devices:
        dev_id = d["id"]
        try:
            flows = requests.get(f"{ONOS_URL}/flows/{dev_id}", auth=ONOS_AUTH, timeout=15).json().get("flows", [])
        except requests.exceptions.RequestException:
            continue
        for f in flows:
            instructions = f.get("treatment", {}).get("instructions", None)
            is_empty = instructions is not None and len(instructions) == 0
            is_noaction = (instructions is not None and len(instructions) == 1
                           and instructions[0].get("type") == "NOACTION")
            if (is_empty or is_noaction) and f.get("appId") != "org.onosproject.core":
                criteria = f.get("selector", {}).get("criteria", [])
                macs = {c.get("type"): c.get("mac") for c in criteria if c.get("type") in ("ETH_SRC", "ETH_DST")}
                src_mac, dst_mac = macs.get("ETH_SRC"), macs.get("ETH_DST")
                if src_mac and dst_mac:
                    links.append({
                        "device": dev_id,
                        "src_mac": src_mac,
                        "src_ip": mac_to_ip.get(src_mac.upper(), "?"),
                        "dst_mac": dst_mac,
                        "dst_ip": mac_to_ip.get(dst_mac.upper(), "?"),
                        "packets_matched": f.get("packets", 0),
                    })

    print(f"Liens bloqués trouvés (calcul direct, fiable) : {len(links)}\n")
    for l in links:
        print(f"  - {l['src_ip']} ({l['src_mac']}) -> {l['dst_ip']} ({l['dst_mac']}) "
              f"sur {l['device']} [{l['packets_matched']} paquet(s) bloqué(s)]")

    if not links:
        print("\nAucun lien bloqué actuellement.")
        return

    facts = "\n".join(
        f"- {l['src_ip']} vers {l['dst_ip']} est bloqué (switch {l['device']})"
        for l in links
    )
    prompt = (
        "Voici une liste de liens réseau bloqués (faits établis, ne les remets pas en question) :\n"
        f"{facts}\n\n"
        "Reformule ça en une phrase claire et naturelle en français, sans ajouter ni "
        "inventer aucune information absente de cette liste :"
    )
    print("\nReformulation par le modèle :\n")
    print(call_ollama(prompt, temperature=0.2).strip())
    print()
    return links


def unblock_link(user_intent):
    """Trouve la règle de blocage correspondant aux deux hôtes mentionnés
    dans l'intention, et la supprime directement (plus fiable que de
    réautoriser, ce qui pourrait laisser deux règles en conflit)."""
    hosts = get_all_hosts()

    # Cherche deux adresses MAC mentionnées dans la phrase
    mac_pattern = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
    macs_in_text = [m.upper() for m in mac_pattern.findall(user_intent)]

    if len(macs_in_text) < 2:
        print("Impossible de trouver deux adresses MAC explicites dans la phrase.\n"
              "Indique les adresses MAC exactes des deux hôtes à débloquer.")
        return

    mac1, mac2 = macs_in_text[0], macs_in_text[1]

    devices = requests.get(f"{ONOS_URL}/devices", auth=ONOS_AUTH, timeout=15).json().get("devices", [])
    for d in devices:
        dev_id = d["id"]
        try:
            flows = requests.get(f"{ONOS_URL}/flows/{dev_id}", auth=ONOS_AUTH, timeout=15).json().get("flows", [])
        except requests.exceptions.RequestException:
            continue
        for f in flows:
            criteria = f.get("selector", {}).get("criteria", [])
            macs = {c.get("type"): (c.get("mac") or "").upper() for c in criteria if c.get("type") in ("ETH_SRC", "ETH_DST")}
            if {macs.get("ETH_SRC"), macs.get("ETH_DST")} == {mac1, mac2}:
                flow_id = f["id"]
                del_resp = requests.delete(
                    f"{ONOS_URL}/flows/{dev_id}/{flow_id}", auth=ONOS_AUTH, timeout=15
                )
                print(f"Règle de blocage trouvée sur {dev_id} (id={flow_id}) -> "
                      f"suppression : statut {del_resp.status_code}")
                return

    print("Aucune règle de blocage trouvée pour cette paire d'adresses.")


# ---------------------------------------------------------------------------
# Mode "analyse des risques structurels" (--find-risks)
# ---------------------------------------------------------------------------
# Detecte les liens critiques (points de defaillance unique) par un calcul
# de graphe deterministe -- PAS par le modele -- puis demande seulement une
# reformulation en phrase claire des faits deja etablis.

def get_infrastructure_links():
    """Recupere les liens switch<->switch connus d'ONOS (pas les liens host)."""
    resp = requests.get(f"{ONOS_URL}/links", auth=ONOS_AUTH, timeout=15)
    resp.raise_for_status()
    return resp.json().get("links", [])


def build_switch_graph(links):
    """Construit un graphe non-oriente {device: set(devices voisins)}."""
    graph = {}
    seen_edges = set()
    for link in links:
        src = link.get("src", {}).get("device")
        dst = link.get("dst", {}).get("device")
        if not src or not dst:
            continue
        edge = tuple(sorted([src, dst]))
        seen_edges.add(edge)
    for a, b in seen_edges:
        graph.setdefault(a, set()).add(b)
        graph.setdefault(b, set()).add(a)
    return graph, seen_edges


def is_connected(graph, all_nodes, removed_edge=None):
    """Verifie si le graphe reste connexe apres avoir retire removed_edge."""
    if not all_nodes:
        return True
    start = next(iter(all_nodes))
    visited = {start}
    stack = [start]
    while stack:
        node = stack.pop()
        for neighbor in graph.get(node, set()):
            edge = tuple(sorted([node, neighbor]))
            if removed_edge and edge == removed_edge:
                continue
            if neighbor not in visited:
                visited.add(neighbor)
                stack.append(neighbor)
    return visited == all_nodes


def find_critical_links(graph, all_nodes, edges):
    """Un lien est critique (point de defaillance unique) si sa suppression
    deconnecte le graphe. Calcul par force brute -- largement suffisant pour
    une petite topologie de test (quelques switches)."""
    critical = []
    for edge in edges:
        if not is_connected(graph, all_nodes, removed_edge=edge):
            critical.append(edge)
    return critical


def find_single_uplink_switches(graph, hosts):
    """Switches qui n'ont qu'une seule connexion vers le reste du reseau --
    si ce lien tombe, tous les hotes sous ce switch sont isoles."""
    hosts_by_device = {}
    for h in hosts:
        for loc in h.get("locations", []):
            dev = loc.get("elementId")
            hosts_by_device.setdefault(dev, []).append(h.get("mac"))

    risky = []
    for device, neighbors in graph.items():
        if len(neighbors) == 1 and device in hosts_by_device:
            risky.append({
                "device": device,
                "only_neighbor": next(iter(neighbors)),
                "hosts_at_risk": hosts_by_device[device],
            })
    return risky


def find_network_risks():
    print("Recuperation de la topologie reelle (liens entre switches)...")
    links = get_infrastructure_links()
    graph, edges = build_switch_graph(links)
    all_nodes = set(graph.keys())
    hosts = get_all_hosts()

    critical_links = find_critical_links(graph, all_nodes, edges)
    single_uplink = find_single_uplink_switches(graph, hosts)

    print(f"\n{len(all_nodes)} switch(es) connu(s), {len(edges)} lien(s) infrastructure.\n")

    print(f"Liens critiques (point de defaillance unique) : {len(critical_links)}")
    for a, b in critical_links:
        print(f"  - {a} <-> {b} : la coupure de ce lien fragmenterait le reseau")

    print(f"\nSwitches avec un seul chemin montant : {len(single_uplink)}")
    for r in single_uplink:
        macs = ", ".join(r["hosts_at_risk"]) if r["hosts_at_risk"] else "aucun hote connu"
        print(f"  - {r['device']} (relie uniquement a {r['only_neighbor']}) "
              f"-- hotes exposes : {macs}")

    if not critical_links and not single_uplink:
        print("\nAucun risque structurel detecte : le reseau semble redondant.")
        return

    facts = []
    for a, b in critical_links:
        facts.append(f"- Le lien {a} <-> {b} est un point de defaillance unique.")
    for r in single_uplink:
        facts.append(f"- Le switch {r['device']} n'a qu'un seul chemin montant "
                      f"(vers {r['only_neighbor']}), exposant les hotes qui y sont connectes.")

    prompt = (
        "Voici une liste de risques structurels reseau detectes (faits etablis, "
        "ne les remets pas en question, n'en invente aucun autre) :\n"
        + "\n".join(facts) +
        "\n\nReformule ces faits en un court avertissement clair en francais, "
        "destine a un operateur reseau, sans ajouter d'information absente de cette liste :"
    )
    print("\nAvertissement reformule par le modele :\n")
    print(call_ollama(prompt, temperature=0.2).strip())
    print()


# ---------------------------------------------------------------------------
# Mode monitoring / risque de saturation (--monitor)
# ---------------------------------------------------------------------------
# Les capacites ci-dessous correspondent EXACTEMENT a celles fixees dans
# topo_8h_6s.py (bw=... sur chaque lien). ONOS n'expose pas nativement la
# capacite configuree cote Mininet/OVS via son API REST -- on la recopie
# ici pour pouvoir calculer un vrai pourcentage d'utilisation.
LINK_CAPACITIES_MBPS = {
    frozenset(["of:0000000000000001", "of:0000000000000005"]): 20,  # s1-r1
    frozenset(["of:0000000000000002", "of:0000000000000005"]): 20,  # s2-r1
    frozenset(["of:0000000000000003", "of:0000000000000006"]): 20,  # s3-r2
    frozenset(["of:0000000000000004", "of:0000000000000006"]): 20,  # s4-r2
    frozenset(["of:0000000000000005", "of:0000000000000006"]): 5,   # r1-r2 (backbone)
}

CONGESTION_THRESHOLD_PCT = 70  # au-dela, le lien est signale a risque

MONITOR_PROMPT = """Tu es un assistant reseau qui alerte sur des risques de
saturation (congestion) detectes sur des liens reseau. Base-toi UNIQUEMENT
sur les faits fournis, sans en inventer ni en omettre.

Reponds en 2-4 phrases claires en francais, texte simple, pas de JSON,
pas de markdown."""


def get_all_port_stats():
    resp = requests.get(f"{ONOS_URL}/statistics/ports", auth=ONOS_AUTH, timeout=15)
    resp.raise_for_status()
    return resp.json().get("statistics", [])


def snapshot_bytes_sent():
    """Retourne {(deviceId, port): bytesSent} pour tous les devices."""
    stats = get_all_port_stats()
    snap = {}
    for dev_stat in stats:
        dev_id = dev_stat.get("device")
        for p in dev_stat.get("ports", []):
            snap[(dev_id, str(p.get("port")))] = p.get("bytesSent", 0)
    return snap


# Fenêtre de mesure : 10 s (deux périodes de mise à jour des compteurs d'ONOS, portStatsPollFrequency = 5 s).
def monitor_link_utilization(interval=10):
    print(f"Mesure du trafic reel sur {interval}s (deux releves de compteurs)...")
    links = get_infrastructure_links()

    snap1 = snapshot_bytes_sent()
    time.sleep(interval)
    snap2 = snapshot_bytes_sent()

    # On mesure le trafic dans les DEUX sens de chaque lien physique et on
    # garde le plus eleve des deux -- un lien bidirectionnel peut porter du
    # trafic dans un seul sens a la fois (ex. h1 -> h5), et ne surveiller
    # qu'un seul cote au hasard risquait de rater le sens actif.
    seen_pairs = set()
    results = []
    for link in links:
        src = link.get("src", {})
        dst = link.get("dst", {})
        src_dev, src_port = src.get("device"), str(src.get("port"))
        dst_dev, dst_port = dst.get("device"), str(dst.get("port"))
        pair_key = frozenset([src_dev, dst_dev])
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)

        candidates = [(src_dev, src_port), (dst_dev, dst_port)]
        best_throughput = 0.0
        for dev, port in candidates:
            b1 = snap1.get((dev, port))
            b2 = snap2.get((dev, port))
            if b1 is None or b2 is None:
                continue
            delta_bytes = max(b2 - b1, 0)
            throughput_mbps = (delta_bytes * 8) / (interval * 1_000_000)
            best_throughput = max(best_throughput, throughput_mbps)

        cap = LINK_CAPACITIES_MBPS.get(pair_key)
        util_pct = round((best_throughput / cap) * 100, 1) if cap else None

        results.append({
            "src": src_dev, "dst": dst_dev,
            "throughput_mbps": round(best_throughput, 3),
            "capacity_mbps": cap,
            "utilization_pct": util_pct,
        })

    results.sort(key=lambda r: r["utilization_pct"] or 0, reverse=True)

    print(f"\n{'Lien':45} {'Debit':>10} {'Capacite':>10} {'Utilisation':>12}")
    for r in results:
        cap_str = f"{r['capacity_mbps']}Mbps" if r["capacity_mbps"] else "?"
        util_str = f"{r['utilization_pct']}%" if r["utilization_pct"] is not None else "?"
        print(f"{r['src']} <-> {r['dst']:20} {r['throughput_mbps']:>7.3f}Mbps "
              f"{cap_str:>10} {util_str:>12}")

    at_risk = [r for r in results if r["utilization_pct"] and r["utilization_pct"] >= CONGESTION_THRESHOLD_PCT]

    if not at_risk:
        print(f"\nAucun lien au-dessus du seuil de {CONGESTION_THRESHOLD_PCT}% actuellement.")
        return results

    facts = "\n".join(
        f"- Le lien {r['src']} <-> {r['dst']} est utilise a {r['utilization_pct']}% "
        f"de sa capacite ({r['capacity_mbps']} Mbps)."
        for r in at_risk
    )
    prompt = f"{MONITOR_PROMPT}\n\nFaits :\n{facts}\n\nAlerte :"
    print(f"\n⚠️  {len(at_risk)} lien(s) au-dessus du seuil de {CONGESTION_THRESHOLD_PCT}% :\n")
    print(call_ollama(prompt, temperature=0.2).strip())
    print()
    return results


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 netintent_light.py \"<intention>\"  ou  --stats  "
              "ou  --find-blocked  ou  --unblock \"<phrase avec 2 MAC>\"")
        sys.exit(1)

    if sys.argv[1] == "--stats":
        run_network_analysis()
        return

    if sys.argv[1] == "--find-blocked":
        find_blocked_links()
        return

    if sys.argv[1] == "--find-risks":
        find_network_risks()
        return

    if sys.argv[1] == "--monitor":
        monitor_link_utilization()
        return

    if sys.argv[1] == "--unblock":
        if len(sys.argv) < 3:
            print("Usage: python3 netintent_light.py --unblock \"Débloque MAC1 et MAC2\"")
            sys.exit(1)
        unblock_link(sys.argv[2])
        return

    user_intent = sys.argv[1]
    print(f"Intention : {user_intent}\n")

    start = time.time()
    try:
        result_json = translate_intent(user_intent)
    except RuntimeError as e:
        print(f"\nÉCHEC : {e}")
        sys.exit(1)
    elapsed = time.time() - start
    print(f"\nJSON généré par le modèle en {elapsed:.1f}s :\n{json.dumps(result_json, indent=2)}")

    result_json, correction_messages = correct_device_ids(result_json)
    if correction_messages:
        print("\n--- Vérification / correction automatique ---")
        for m in correction_messages:
            print(f"  • {m}")
        print(f"\nJSON après correction :\n{json.dumps(result_json, indent=2)}")

    if not check_before_install(result_json):
        sys.exit(0)

    device_id = get_device_id_for_check(result_json)
    if device_id:
        print(f"\nVérification des conflits sur {device_id}...")
        t0 = time.time()
        conflicts, n_rules = check_conflicts(device_id, result_json)
        print(f"Règles examinées : {n_rules}")
        print(f"Vérification des conflits terminée en {time.time() - t0:.2f}s")
        if conflicts:
            print(f"\n⚠️  {len(conflicts)} conflit(s) potentiel(s) détecté(s) :")
            for i, c in enumerate(conflicts, 1):
                print_conflict(c, i)
            answer = input("\nInstaller quand même cette règle ? (o/n) : ").strip().lower()
            if answer != "o":
                print("Installation annulée par l'utilisateur suite au conflit détecté.")
                sys.exit(0)
        else:
            print("Aucun conflit détecté.")
    else:
        print("\n(Vérification de conflit non applicable pour ce type d'intent.)")

    if os.environ.get("SANS_INSTALLATION") == "1":
        print("\nMode essai : la règle n'est pas installée.")
        return

    resp = push_intent_to_onos(result_json)
    print(f"\nStatut ONOS : {resp.status_code}")
    if resp.status_code >= 400:
        print(f"Détail de l'erreur : {resp.text}")


if __name__ == "__main__":
    main()
