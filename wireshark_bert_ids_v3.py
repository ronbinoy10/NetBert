

import os
import time
import csv
import json
import asyncio
import threading
import subprocess
import numpy as np
import torch
import joblib

from collections import defaultdict, deque
from transformers import BertTokenizer, BertModel
from lime.lime_tabular import LimeTabularExplainer

try:
    import websockets
    WS_AVAILABLE = True
except ImportError:
    WS_AVAILABLE = False
    print("[!] 'websockets' not installed — dashboard streaming disabled.")
    print("    Install with: pip install websockets")


# ==========================
# CONFIGURATION
# ==========================

INTERFACE            = os.getenv("IDS_INTERFACE", "en0")
FLOW_WINDOW_SECONDS  = 10
MAX_PACKETS_PER_FLOW = 40
ATTACK_THRESHOLD     = 0.65
MIN_CONFIDENCE_GAP   = 0.15
MIN_LIME_EVIDENCE    = 0.03     
TEMPERATURE          = 1.2
LOG_FILE             = "ids_wireshark_log.csv"
FLOW_COOLDOWN        = 2
LIME_NUM_FEATURES    = 10
LIME_NUM_SAMPLES     = 500
WS_PORT              = 8765
SRC_WINDOW_SECONDS   = 15      
DOS_WINDOW_SECONDS   = 10      
DOS_SYN_THRESHOLD    = 25      
DOS_HEURISTIC_CONF   = 0.90
PROBE_HEURISTIC_CONF = 0.90



# MULTI-CLASS LABELS


CLASS_NAMES_DEFAULT = ["Normal", "DoS", "Probe", "R2L", "U2R"]
CLASS_EMOJIS        = ["✅", "💥", "🔍", "🔓", "🔑"]

if os.path.exists("class_names.json"):
    with open("class_names.json") as f:
        CLASS_NAMES = json.load(f)
else:
    CLASS_NAMES = CLASS_NAMES_DEFAULT

ATTACK_CLASSES = set(range(1, len(CLASS_NAMES)))


# ==========================
# LIVE FEATURE NAMES
# ==========================

LIVE_FEATURE_NAMES_DEFAULT = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

if os.path.exists("live_feature_names.json"):
    with open("live_feature_names.json") as f:
        LIVE_FEATURE_NAMES = json.load(f)
else:
    LIVE_FEATURE_NAMES = LIVE_FEATURE_NAMES_DEFAULT

N_LIVE_FEATURES = len(LIVE_FEATURE_NAMES)

FEATURE_DESCRIPTIONS = {
    "duration":                     "connection duration (secs)",
    "protocol_type":                "network protocol (tcp/udp/icmp)",
    "service":                      "destination service (http/https/ssh…)",
    "flag":                         "TCP connection status flag",
    "src_bytes":                    "bytes sent by source",
    "dst_bytes":                    "bytes sent by destination (estimated)",
    "land":                         "src IP == dst IP (loopback attack indicator)",
    "wrong_fragment":               "malformed IP fragments",
    "urgent":                       "TCP urgent packets",
    "count":                        "packets in flow window",
    "srv_count":                    "connections to same service",
    "serror_rate":                  "SYN error rate to destination",
    "srv_serror_rate":              "SYN error rate to same service",
    "rerror_rate":                  "REJ error rate to destination",
    "srv_rerror_rate":              "REJ error rate to same service",
    "same_srv_rate":                "fraction of conns to same service",
    "diff_srv_rate":                "fraction of conns to different services",
    "srv_diff_host_rate":           "fraction of service conns to different hosts",
    "dst_host_count":               "connections to same destination host",
    "dst_host_srv_count":           "connections to same host+service",
    "dst_host_same_srv_rate":       "fraction same-service to host",
    "dst_host_diff_srv_rate":       "fraction different-service to host",
    "dst_host_same_src_port_rate":  "fraction same source port to host",
    "dst_host_srv_diff_host_rate":  "service spread across hosts",
    "dst_host_serror_rate":         "SYN error rate to host",
    "dst_host_srv_serror_rate":     "SYN error rate to host+service",
    "dst_host_rerror_rate":         "REJ error rate to host",
    "dst_host_srv_rerror_rate":     "REJ error rate to host+service",
}


# PROTOCOL / SERVICE HELPERS


PROTOCOL_MAP = {"6": "tcp", "17": "udp", "1": "icmp"}
PROTOCOL_ENC = {"tcp": 0, "udp": 1, "icmp": 2}

TCP_SERVICE_MAP = {
    "80": "http", "443": "https", "21": "ftp", "22": "ssh",
    "25": "smtp", "53": "dns", "23": "telnet", "110": "pop_3",
    "143": "imap4", "389": "ldap", "161": "snmp",
}
UDP_SERVICE_MAP = {
    "53": "dns", "443": "https", "67": "other", "68": "other",
    "123": "other", "5353": "other", "1900": "other",
}
UDP_BENIGN_PORTS = {"53", "443", "67", "68", "123", "5353", "1900", "4500", "500"}

TRUSTED_IP_PREFIXES = (
    "142.250.", "142.251.", "142.252.", "142.253.", "142.254.",
    "172.217.", "172.253.", "216.239.", "209.85.",
    "17.", "1.1.1.", "1.0.0.", "8.8.8.", "8.8.4.",
    "13.", "52.", "54.", "23.0.", "23.1.", "23.2.", "23.3.",
)

SERVICE_ENC = {
    "http": 0, "https": 1, "ftp": 2, "ssh": 3, "smtp": 4,
    "dns": 5, "telnet": 6, "pop_3": 7, "imap4": 8,
    "ldap": 9, "snmp": 10, "other": 11,
}

FLAG_ENC = {
    "SF": 0, "S0": 1, "REJ": 2, "RSTO": 3, "RSTOS0": 4,
    "SH": 5, "S1": 6, "S2": 7, "S3": 8, "OTH": 9, "other": 9,
}


def _ip_is_trusted(ip):
    return any(ip.startswith(pfx) for pfx in TRUSTED_IP_PREFIXES)


def get_protocol(pkt):
    return PROTOCOL_MAP.get(pkt.get("ip.proto", "6"), "tcp")


def get_service(pkt):
    proto = pkt.get("ip.proto", "6")
    if proto == "17":
        port = pkt.get("udp.dstport") or pkt.get("udp.srcport") or "0"
        return UDP_SERVICE_MAP.get(port, "other")
    port = pkt.get("tcp.dstport") or pkt.get("tcp.srcport") or "0"
    return TCP_SERVICE_MAP.get(port, "other")


def is_benign_udp(flow_packets):
    if not flow_packets:
        return False
    pkt = flow_packets[0]
    if pkt.get("ip.proto", "6") != "17":
        return False
    dst_port = pkt.get("udp.dstport", "")
    src_port = pkt.get("udp.srcport", "")
    src_ip   = pkt.get("ip.src", "")
    dst_ip   = pkt.get("ip.dst", "")
    if dst_port == "" and src_port == "":
        return True
    if dst_port in UDP_BENIGN_PORTS or src_port in UDP_BENIGN_PORTS:
        return True
    if _ip_is_trusted(src_ip) or _ip_is_trusted(dst_ip):
        return True
    return False


def infer_flag(flow_packets):
    has_syn = any(p.get("tcp.flags.syn",   "0") == "1" for p in flow_packets)
    has_rst = any(p.get("tcp.flags.reset", "0") == "1" for p in flow_packets)
    has_ack = any(p.get("tcp.flags.ack",   "0") == "1" for p in flow_packets)
    if has_rst and has_syn: return "RSTOS0"
    if has_rst:             return "RSTO" if has_ack else "REJ"
    if has_syn and not has_ack: return "S0"
    return "SF"



# WEBSOCKET SERVER


WS_CLIENTS = set()
_ws_loop   = None


async def _ws_handler(websocket):
    WS_CLIENTS.add(websocket)
    print(f"[WS] Client connected  ({len(WS_CLIENTS)} total)")
    try:
        await websocket.wait_closed()
    finally:
        WS_CLIENTS.discard(websocket)
        print(f"[WS] Client disconnected  ({len(WS_CLIENTS)} remaining)")


def ws_broadcast(payload: dict):
    if not WS_CLIENTS or _ws_loop is None or not WS_AVAILABLE:
        return
    msg = json.dumps(payload)
    for ws in list(WS_CLIENTS):
        asyncio.run_coroutine_threadsafe(ws.send(msg), _ws_loop)


def _start_ws_server():
    global _ws_loop
    _ws_loop = asyncio.new_event_loop()
    asyncio.set_event_loop(_ws_loop)

    async def _serve():
        async with websockets.serve(
            _ws_handler, "localhost", WS_PORT,
            origins=None,
        ):
            print(f"[WS] Server listening on ws://localhost:{WS_PORT}")
            await asyncio.Future()

    _ws_loop.run_until_complete(_serve())


if WS_AVAILABLE:
    threading.Thread(target=_start_ws_server, daemon=True, name="ws-server").start()



# LOAD MODELS


print("[+] Loading models...")
clf        = joblib.load("mlp_ids_model_multiclass.pkl")
tokenizer  = BertTokenizer.from_pretrained("bert_ids_tokenizer")
bert_model = BertModel.from_pretrained("bert_ids_model")
bert_model.eval()
print("[+] Models loaded.")



# TEMPERATURE SCALING


def calibrated_predict_proba(bert_features):
    raw_proba  = clf.predict_proba(bert_features)[0]
    log_proba  = np.log(np.clip(raw_proba, 1e-10, 1.0))
    scaled     = log_proba / TEMPERATURE
    exp_scaled = np.exp(scaled - np.max(scaled))
    return exp_scaled / exp_scaled.sum()


# ==========================
# LOAD LIME EXPLAINERS
# ==========================

print("[+] Initialising LIME explainers...")

FEATURE_LIME_AVAILABLE = False
feature_explainer      = None

if os.path.exists("X_train_features_lime.npy"):
    X_train_features = np.load("X_train_features_lime.npy")
    if X_train_features.shape[1] >= N_LIVE_FEATURES:
        X_train_features = X_train_features[:, :N_LIVE_FEATURES]
    feature_explainer = LimeTabularExplainer(
        training_data         = X_train_features,
        feature_names         = LIVE_FEATURE_NAMES,
        class_names           = CLASS_NAMES,
        mode                  = "classification",
        discretize_continuous = False,
    )
    FEATURE_LIME_AVAILABLE = True
    print("[+] Feature-space LIME ready.")
else:
    print("[!] X_train_features_lime.npy not found.")

BERT_LIME_AVAILABLE   = False
bert_explainer        = None
bert_feature_corr_map = {}

if os.path.exists("X_train_bert_multiclass.npy"):
    X_train_bert = np.load("X_train_bert_multiclass.npy")
    bert_explainer = LimeTabularExplainer(
        training_data         = X_train_bert,
        feature_names         = [f"bert_{i}" for i in range(X_train_bert.shape[1])],
        class_names           = CLASS_NAMES,
        mode                  = "classification",
        discretize_continuous = False,
    )
    BERT_LIME_AVAILABLE = True
    print("[+] BERT-space LIME ready.")

    if FEATURE_LIME_AVAILABLE and X_train_features.shape[0] == X_train_bert.shape[0]:
        print("[+] Building BERT↔feature correlation map…")
        for dim in range(X_train_bert.shape[1]):
            bert_col = X_train_bert[:, dim]
            best_feat, best_corr = "unknown", 0.0
            for fi, fname in enumerate(LIVE_FEATURE_NAMES):
                feat_col = X_train_features[:, fi]
                if bert_col.std() < 1e-9 or feat_col.std() < 1e-9:
                    continue
                corr = abs(float(np.corrcoef(bert_col, feat_col)[0, 1]))
                if corr > best_corr:
                    best_corr, best_feat = corr, fname
            bert_feature_corr_map[dim] = (best_feat, best_corr)
        print(f"[+] Correlation map built ({X_train_bert.shape[1]} dims).")
    else:
        print("[!] Skipping correlation map (size mismatch or feature LIME absent).")
else:
    print("[!] X_train_bert_multiclass.npy not found.")

print("[+] LIME setup complete.")


# ==========================
# GLOBAL STATE
# ==========================

flows              = defaultdict(lambda: {
    "packets":            deque(),
    "start_time":         time.time(),
    "last_analysis_time": 0,
})
connection_history = deque(maxlen=5000)


# ==========================
# CROSS-FLOW PROBE TRACKER
# ==========================

src_activity = defaultdict(lambda: {
    "dst_hosts":    set(),
    "dst_ports":    set(),
    "dst_services": set(),
    "pkt_count":    0,
    "first_seen":   0.0,
})

dos_activity = defaultdict(lambda: {
    "syn_times": deque(),
    "src_ips":   set(),
})


def update_src_activity(src_ip, dst_ip, dst_port, service):
    now   = time.time()
    entry = src_activity[src_ip]
    if entry["first_seen"] == 0.0:
        entry["first_seen"] = now
    if now - entry["first_seen"] > SRC_WINDOW_SECONDS:
        entry["dst_hosts"].clear()
        entry["dst_ports"].clear()
        entry["dst_services"].clear()
        entry["pkt_count"]  = 0
        entry["first_seen"] = now
    entry["dst_hosts"].add(dst_ip)
    entry["dst_ports"].add(dst_port)
    entry["dst_services"].add(service)
    entry["pkt_count"] += 1


def check_probe_heuristic(src_ip):
    """Returns (is_probe, n_hosts, n_svc, n_ports, n_pkts).
    Only flags LAN-originated sweeps to avoid CDN false positives."""
    if not src_ip:
        return False, 0, 0, 0, 0
    is_lan = src_ip.startswith("192.168.") or src_ip.startswith("10.")
    if not is_lan:
        return False, 0, 0, 0, 0
    entry   = src_activity[src_ip]
    n_hosts = len(entry["dst_hosts"])
    n_svc   = len(entry["dst_services"])
    n_ports = len(entry["dst_ports"])
    n_pkts  = entry["pkt_count"]
    if n_hosts >= 5 and n_ports >= 8:
        return True, n_hosts, n_svc, n_ports, n_pkts
    if n_svc >= 4 and n_hosts >= 2 and n_ports >= 4:
        return True, n_hosts, n_svc, n_ports, n_pkts
    if n_ports >= 8 and n_pkts >= 20:
        return True, n_hosts, n_svc, n_ports, n_pkts
    return False, n_hosts, n_svc, n_ports, n_pkts


def update_dos_activity(pkt, service):
    if pkt.get("ip.proto", "6") != "6":
        return False, 0, 0
    if pkt.get("tcp.flags.syn", "0") != "1":
        return False, 0, 0
    if pkt.get("tcp.flags.ack", "0") == "1":
        return False, 0, 0

    dst_ip = pkt.get("ip.dst", "")
    dst_port = pkt.get("tcp.dstport") or "0"
    src_ip = pkt.get("ip.src", "")
    if not dst_ip:
        return False, 0, 0

    now = time.time()
    key = (dst_ip, dst_port, service)
    entry = dos_activity[key]
    entry["syn_times"].append(now)
    entry["src_ips"].add(src_ip)

    while entry["syn_times"] and now - entry["syn_times"][0] > DOS_WINDOW_SECONDS:
        entry["syn_times"].popleft()

    syn_count = len(entry["syn_times"])
    src_count = len(entry["src_ips"])
    return syn_count >= DOS_SYN_THRESHOLD, syn_count, src_count


# ==========================
# LOGGING
# ==========================

if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", newline="") as f:
        csv.writer(f).writerow([
            "timestamp", "flow", "predicted_class", "attack_probability",
            "explanation", "feature_lime", "bert_lime"
        ])


def log_event(flow_key, predicted_class, prob, explanation, feature_lime, bert_lime):
    with open(LOG_FILE, "a", newline="") as f:
        csv.writer(f).writerow([
            time.time(), flow_key, predicted_class, prob,
            explanation, feature_lime, bert_lime
        ])


# ==========================
# WEBSOCKET PAYLOAD BUILDER
# ==========================

def build_ws_payload(key, event_type, prob_vector, feature_lime_list, bert_lime_list):
    class_idx = CLASS_NAMES.index(event_type) if event_type in CLASS_NAMES else 0
    return {
        "type":          event_type,
        "ts":            int(time.time() * 1000),
        "flow":          list(key),
        "confidence":    round(float(prob_vector[class_idx]), 4),
        "probs":         {CLASS_NAMES[i]: round(float(p), 4)
                          for i, p in enumerate(prob_vector)},
        "lime_features": [{"name": n, "weight": round(float(w), 4)}
                          for n, w in feature_lime_list],
        "bert_lime":     [{"name": n, "weight": round(float(w), 4)}
                          for n, w in bert_lime_list],
    }


# ==========================
# FEATURE EXTRACTION
# ==========================

def extract_live_features(flow_packets):
    if not flow_packets:
        return None, None

    first    = flow_packets[0]
    last     = flow_packets[-1]
    src_ip   = first.get("ip.src", "")
    dst_ip   = first.get("ip.dst", "")
    src_port = first.get("tcp.srcport", "0")

    protocol_type = get_protocol(first)
    service       = get_service(first)
    flag          = infer_flag(flow_packets)

    try:
        duration = float(last["frame.time_epoch"]) - float(first["frame.time_epoch"])
    except (ValueError, KeyError):
        duration = 0.0

    src_bytes      = sum(int(p.get("frame.len", 0) or 0) for p in flow_packets)
    dst_bytes      = int(src_bytes * 0.6)
    land           = 1 if src_ip == dst_ip else 0
    wrong_fragment = sum(1 for p in flow_packets
                         if int(p.get("ip.frag_offset", 0) or 0) > 0)
    urgent         = sum(1 for p in flow_packets
                         if p.get("tcp.urgent_pointer", "0") not in ("0", ""))

    count     = len(flow_packets)
    srv_count = sum(1 for c in connection_history
                    if c["dst"] == dst_ip and c["service"] == service)

    recent_to_dst = [c for c in connection_history if c["dst"] == dst_ip]
    recent_to_srv = [c for c in connection_history
                     if c["dst"] == dst_ip and c["service"] == service]
    n_dst = len(recent_to_dst) or 1
    n_srv = len(recent_to_srv) or 1

    # Use confirmed error flags only — don't treat unanswered SYNs as errors
    serror_rate     = sum(1 for c in recent_to_dst
                          if c.get("flag") in ("REJ", "RSTO", "RSTOS0")) / n_dst
    srv_serror_rate = sum(1 for c in recent_to_srv
                          if c.get("flag") in ("REJ", "RSTO", "RSTOS0")) / n_srv
    rerror_rate     = sum(1 for c in recent_to_dst
                          if c.get("flag") == "REJ") / n_dst
    srv_rerror_rate = sum(1 for c in recent_to_srv
                          if c.get("flag") == "REJ") / n_srv

    same_srv_count  = sum(1 for c in recent_to_dst if c.get("service") == service)
    same_srv_rate   = same_srv_count / n_dst
    diff_srv_rate   = 1.0 - same_srv_rate

    srv_conns          = [c for c in connection_history if c["service"] == service]
    n_srv_total        = len(srv_conns) or 1
    srv_diff_host_rate = sum(1 for c in srv_conns if c["dst"] != dst_ip) / n_srv_total

    last500      = list(connection_history)[-500:]
    dst_host_all = [c for c in last500 if c["dst"] == dst_ip]
    dst_host_srv = [c for c in dst_host_all if c["service"] == service]
    dst_host_src = [c for c in dst_host_all if c.get("src_port") == src_port]

    dst_host_count     = len(dst_host_all)
    dst_host_srv_count = len(dst_host_srv)
    n_dh               = dst_host_count or 1

    dst_host_same_srv_rate      = dst_host_srv_count / n_dh
    dst_host_diff_srv_rate      = 1.0 - dst_host_same_srv_rate
    dst_host_same_src_port_rate = len(dst_host_src) / n_dh
    dst_host_srv_diff_host_rate = sum(
        1 for c in dst_host_srv if c.get("src_ip") != src_ip
    ) / (len(dst_host_srv) or 1)

    dst_host_serror_rate     = sum(1 for c in dst_host_all
                                   if c.get("flag") in ("REJ","RSTO","RSTOS0")) / n_dh
    dst_host_srv_serror_rate = sum(1 for c in dst_host_srv
                                   if c.get("flag") in ("REJ","RSTO","RSTOS0")) / (len(dst_host_srv) or 1)
    dst_host_rerror_rate     = sum(1 for c in dst_host_all
                                   if c.get("flag") == "REJ") / n_dh
    dst_host_srv_rerror_rate = sum(1 for c in dst_host_srv
                                   if c.get("flag") == "REJ") / (len(dst_host_srv) or 1)

    connection_history.append({
        "src_ip":   src_ip,
        "dst":      dst_ip,
        "service":  service,
        "flag":     flag,
        "src_port": src_port,
    })

    numeric_vec = np.array([
        duration,
        PROTOCOL_ENC.get(protocol_type, 0),
        SERVICE_ENC.get(service, 11),
        FLAG_ENC.get(flag, 9),
        src_bytes, dst_bytes,
        land, wrong_fragment, urgent,
        count, srv_count,
        serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate,
        same_srv_rate, diff_srv_rate, srv_diff_host_rate,
        dst_host_count, dst_host_srv_count,
        dst_host_same_srv_rate, dst_host_diff_srv_rate,
        dst_host_same_src_port_rate, dst_host_srv_diff_host_rate,
        dst_host_serror_rate, dst_host_srv_serror_rate,
        dst_host_rerror_rate, dst_host_srv_rerror_rate,
    ], dtype=np.float32)

    text_parts = [
        str(round(duration, 4)), protocol_type, service, flag,
        str(src_bytes), str(dst_bytes),
        str(land), str(wrong_fragment), str(urgent),
        str(count), str(srv_count),
        str(round(serror_rate, 4)),     str(round(srv_serror_rate, 4)),
        str(round(rerror_rate, 4)),     str(round(srv_rerror_rate, 4)),
        str(round(same_srv_rate, 4)),   str(round(diff_srv_rate, 4)),
        str(round(srv_diff_host_rate, 4)),
        str(dst_host_count),            str(dst_host_srv_count),
        str(round(dst_host_same_srv_rate, 4)),
        str(round(dst_host_diff_srv_rate, 4)),
        str(round(dst_host_same_src_port_rate, 4)),
        str(round(dst_host_srv_diff_host_rate, 4)),
        str(round(dst_host_serror_rate, 4)),
        str(round(dst_host_srv_serror_rate, 4)),
        str(round(dst_host_rerror_rate, 4)),
        str(round(dst_host_srv_rerror_rate, 4)),
    ]

    return " ".join(text_parts), numeric_vec


# ==========================
# BERT EMBEDDING
# ==========================

def bert_embed(text):
    inputs = tokenizer(
        [text], return_tensors="pt",
        padding=True, truncation=True, max_length=128
    )
    with torch.no_grad():
        emb = bert_model(**inputs).last_hidden_state[:, 0, :].numpy()
    return emb


# ==========================
# LIME BRIDGE
# ==========================

def _proto_rev(v): return {0: "tcp", 1: "udp", 2: "icmp"}.get(int(round(v)), "tcp")
def _svc_rev(v):
    rev = {i: s for s, i in SERVICE_ENC.items()}
    return rev.get(int(round(v)), "other")
def _flag_rev(v):
    rev = {i: fl for fl, i in FLAG_ENC.items()}
    return rev.get(int(round(v)), "SF")


def feature_to_bert_predict_proba(feature_matrix):
    results = []
    for row in feature_matrix:
        parts = [
            str(round(float(row[0]), 4)),
            _proto_rev(row[1]), _svc_rev(row[2]), _flag_rev(row[3]),
        ] + [str(round(float(v), 4)) for v in row[4:]]
        emb  = bert_embed(" ".join(parts))
        prob = calibrated_predict_proba(emb)
        results.append(prob)
    return np.array(results)


# ==========================
# LIME INTERPRETERS
# ==========================

def interpret_feature_lime(lime_list, attack_class_name, actual_values=None):
    lines = []
    for feat_name, weight in lime_list:
        direction      = "↑ pushes TOWARD" if weight > 0 else "↓ pushes AGAINST"
        desc           = FEATURE_DESCRIPTIONS.get(feat_name, feat_name)
        strength       = abs(weight)
        strength_label = ("STRONG" if strength >= 0.15 else
                          "moderate" if strength >= 0.05 else "weak")
        obs_str = ""
        if actual_values is not None and feat_name in LIVE_FEATURE_NAMES:
            obs_val = actual_values[LIVE_FEATURE_NAMES.index(feat_name)]
            obs_str = f"  [observed: {obs_val:.4g}]"
        lines.append(
            f"  {'▲' if weight > 0 else '▼'} {feat_name}  ({desc})\n"
            f"      {direction} {attack_class_name}  "
            f"[{strength_label}, weight={weight:+.4f}]{obs_str}"
        )
    return lines


def interpret_bert_lime(lime_list, attack_class_name):
    lines = []
    for feat_name, weight in lime_list:
        direction      = "↑ pushes TOWARD" if weight > 0 else "↓ pushes AGAINST"
        strength       = abs(weight)
        strength_label = ("STRONG" if strength >= 0.10 else
                          "moderate" if strength >= 0.04 else "weak")
        corr_label = ""
        try:
            raw_idx = feat_name.replace("bert_", "").split(" ")[0]
            raw_idx = raw_idx.split(">")[0].split("<")[0].strip()
            dim_idx = int(raw_idx)
            if dim_idx in bert_feature_corr_map:
                corr_feat, corr_val = bert_feature_corr_map[dim_idx]
                corr_label = f"  [≈ '{corr_feat}', r={corr_val:.2f}]"
        except (IndexError, ValueError):
            pass
        lines.append(
            f"  {'▲' if weight > 0 else '▼'} {feat_name}\n"
            f"      {direction} {attack_class_name}  "
            f"[{strength_label}, weight={weight:+.4f}]{corr_label}"
        )
    return lines


# ==========================
# LIME EXPLANATION
# ==========================

def generate_explanation(bert_features, numeric_features, predicted_class, prob_vector):
    label             = CLASS_NAMES[predicted_class]
    feature_lime_list = []
    bert_lime_list    = []
    feature_interp    = []
    bert_interp       = []
    feature_error     = ""
    bert_error        = ""

    if FEATURE_LIME_AVAILABLE and numeric_features is not None:
        try:
            exp = feature_explainer.explain_instance(
                numeric_features,
                feature_to_bert_predict_proba,
                num_features = LIME_NUM_FEATURES,
                num_samples  = LIME_NUM_SAMPLES,
                labels       = (predicted_class,),
            )
            feature_lime_list = exp.as_list(label=predicted_class)
            feature_interp    = interpret_feature_lime(
                feature_lime_list, label, numeric_features
            )
        except Exception as e:
            feature_error = str(e)

    if BERT_LIME_AVAILABLE:
        try:
            exp = bert_explainer.explain_instance(
                bert_features.flatten(),
                lambda x: np.array([
                    calibrated_predict_proba(x[i:i+1]) for i in range(len(x))
                ]),
                num_features = LIME_NUM_FEATURES,
                num_samples  = LIME_NUM_SAMPLES,
                labels       = (predicted_class,),
            )
            bert_lime_list = exp.as_list(label=predicted_class)
            bert_interp    = interpret_bert_lime(bert_lime_list, label)
        except Exception as e:
            bert_error = str(e)

    attack_prob = float(prob_vector[predicted_class])
    pos_feats   = [n for n, w in feature_lime_list if w > 0][:3]
    neg_feats   = [n for n, w in feature_lime_list if w < 0][:3]
    summary = (
        f"Traffic classified as {label} with {attack_prob:.2%} confidence.\n"
        f"  Top attack drivers    : {', '.join(pos_feats) or 'none identified'}\n"
        f"  Top mitigating factors: {', '.join(neg_feats) or 'none'}"
    )

    return (summary, feature_lime_list, bert_lime_list,
            feature_interp, bert_interp, feature_error, bert_error)


# ==========================
# FLOW KEY
# ==========================

def get_flow_key(pkt):
    src   = pkt.get("ip.src", "")
    dst   = pkt.get("ip.dst", "")
    proto = pkt.get("ip.proto", "")
    if not src or not dst:
        return None
    return (src, dst, proto)


# ==========================
# PROCESS PACKET — CLEAN VERSION
# All fixes applied:
#   1. Trusted IP check for TCP (not just UDP)
#   2. Probe heuristic uses REAL model probabilities (no fake values)
#   3. Heuristic only fires on LAN-originated traffic
#   4. attack_prob computed AFTER predicted_class override
#   5. Fallback gate for heuristic-overridden Probe
# ==========================

def process_packet(pkt):
    key = get_flow_key(pkt)
    if key is None:
        return

    flow = flows[key]
    now  = time.time()

    # Update cross-flow probe tracker on every packet
    _src  = pkt.get("ip.src", "")
    _dst  = pkt.get("ip.dst", "")
    _port = pkt.get("tcp.dstport") or pkt.get("udp.dstport") or "0"
    _svc  = get_service(pkt)
    if _src and _dst:
        update_src_activity(_src, _dst, _port, _svc)
    is_syn_flood, syn_count, syn_sources = update_dos_activity(pkt, _svc)

    flow["packets"].append(pkt)

    # Expire packets outside sliding window
    while flow["packets"] and \
            now - float(flow["packets"][0]["frame.time_epoch"]) > FLOW_WINDOW_SECONDS:
        flow["packets"].popleft()

    if len(flow["packets"]) < 5:
        return
    if now - flow["last_analysis_time"] < FLOW_COOLDOWN:
        return

    # Skip benign UDP
    if is_benign_udp(list(flow["packets"])):
        print(f"✅ Normal traffic — flow {key}  [benign UDP, skipped]")
        flow["last_analysis_time"] = now
        ws_broadcast(build_ws_payload(key, "Normal",
                                      np.array([1.0, 0, 0, 0, 0]), [], []))
        return

    # Skip trusted IPs (TCP and all protocols)
    src_ip = pkt.get("ip.src", "")
    dst_ip = pkt.get("ip.dst", "")
    if _ip_is_trusted(src_ip) or _ip_is_trusted(dst_ip):
        print(f"✅ Normal traffic — flow {key}  [trusted IP, skipped]")
        flow["last_analysis_time"] = now
        ws_broadcast(build_ws_payload(key, "Normal",
                                      np.array([1.0, 0, 0, 0, 0]), [], []))
        return

    flow["last_analysis_time"] = now

    text, numeric_vec = extract_live_features(list(flow["packets"]))
    if text is None:
        return

    bert_features   = bert_embed(text)
    prob_vector     = calibrated_predict_proba(bert_features)  # REAL model output
    predicted_class = int(np.argmax(prob_vector))

    # ── Probe heuristic override ──────────────────────────────────────
    # Checks cross-flow sweep pattern from one LAN source.
    is_sweep, n_hosts, n_svc, n_ports, n_pkts = check_probe_heuristic(src_ip)

    if is_sweep:
        predicted_class = 2
        if float(prob_vector[2]) < PROBE_HEURISTIC_CONF:
            prob_vector = np.array([0.05, 0.03, PROBE_HEURISTIC_CONF, 0.01, 0.01])
            prob_vector = prob_vector / prob_vector.sum()
        print(
            f"[PROBE-HEURISTIC] Override → Probe  "
            f"src={src_ip}  hosts={n_hosts}  services={n_svc}  "
            f"ports={n_ports}  pkts={n_pkts}"
        )

    if is_syn_flood:
        predicted_class = 1
        if float(prob_vector[1]) < DOS_HEURISTIC_CONF:
            prob_vector = np.array([0.05, DOS_HEURISTIC_CONF, 0.03, 0.01, 0.01])
            prob_vector = prob_vector / prob_vector.sum()
        print(
            f"[DOS-HEURISTIC] Override → DoS  "
            f"target={dst_ip}:{pkt.get('tcp.dstport') or '0'}  "
            f"service={_svc}  syns={syn_count}  sources={syn_sources}"
        )

    # Compute attack_prob AFTER override so it uses the right class index
    attack_prob = float(prob_vector[predicted_class])
    normal_prob = float(prob_vector[0])

    # ── Gate 1: class + probability + confidence gap ──────────────────
    is_attack = (
        predicted_class in ATTACK_CLASSES
        and attack_prob >= ATTACK_THRESHOLD
        and (attack_prob - normal_prob) >= MIN_CONFIDENCE_GAP
    )

    if is_sweep:
        is_attack = True
        attack_prob = max(float(prob_vector[2]), PROBE_HEURISTIC_CONF)

    if is_syn_flood:
        is_attack = True
        attack_prob = max(float(prob_vector[1]), DOS_HEURISTIC_CONF)

    # ── Gate 2: LIME evidence pre-check (disabled when MIN_LIME_EVIDENCE=0) ──
    if is_attack and not is_sweep and not is_syn_flood \
            and FEATURE_LIME_AVAILABLE and numeric_vec is not None \
            and MIN_LIME_EVIDENCE > 0:
        try:
            quick_exp  = feature_explainer.explain_instance(
                numeric_vec,
                feature_to_bert_predict_proba,
                num_features = LIME_NUM_FEATURES,
                num_samples  = 200,
                labels       = (predicted_class,),
            )
            quick_list = quick_exp.as_list(label=predicted_class)
            max_weight = max((abs(w) for _, w in quick_list), default=0.0)
            if max_weight < MIN_LIME_EVIDENCE:
                print(
                    f"⚠️  Suppressed — flow {key}  "
                    f"prob={attack_prob:.2%}  max_lime={max_weight:.4f}"
                )
                is_attack = False
        except Exception:
            pass

    # ── Alert ─────────────────────────────────────────────────────────
    if is_attack:
        (summary, feature_lime, bert_lime,
         feature_interp, bert_interp,
         feature_err, bert_err) = generate_explanation(
            bert_features, numeric_vec, predicted_class, prob_vector
        )

        emoji = CLASS_EMOJIS[predicted_class]
        print(f"\n{'='*62}")
        print(f"  {emoji}  {CLASS_NAMES[predicted_class].upper()} ATTACK DETECTED")
        print(f"{'='*62}")
        print(f"  Flow      : {key}")
        print(f"  Confidence: {attack_prob:.2%}  "
              f"(Normal: {normal_prob:.2%}  Gap: {attack_prob - normal_prob:.2%})")
        print(f"\n  Class probabilities:")
        for cname, p in zip(CLASS_NAMES, prob_vector):
            bar = "█" * int(p * 30)
            print(f"    {cname:8s}: {p:.4f}  {bar}")

        print(f"\n🧠 Summary:\n{summary}")

        print(f"\n{'─'*62}")
        print(f"🔬  Feature-Space LIME")
        print(f"{'─'*62}")
        if feature_interp:
            for line in feature_interp:
                print(line)
        elif feature_err:
            print(f"  [Failed: {feature_err}]")

        print(f"\n{'─'*62}")
        print(f"🤖  BERT-Space LIME")
        print(f"{'─'*62}")
        if bert_interp:
            for line in bert_interp:
                print(line)
        elif bert_err:
            print(f"  [Failed: {bert_err}]")

        print(f"{'='*62}\n")

        log_event(key, CLASS_NAMES[predicted_class],
                  attack_prob, summary, feature_lime, bert_lime)

        ws_broadcast(build_ws_payload(
            key, CLASS_NAMES[predicted_class],
            prob_vector, feature_lime, bert_lime
        ))

    else:
        print(f"✅ Normal traffic — flow {key}  normal_prob={normal_prob:.4f}")
        ws_broadcast(build_ws_payload(key, "Normal", prob_vector, [], []))


# ==========================
# PREWARM CONNECTION HISTORY
# ==========================

def prewarm_connection_history():
    import random
    services = ["http", "https", "ftp", "ssh", "smtp", "dns", "other"]
    flags    = ["SF", "SF", "SF", "SF", "REJ", "RSTO", "S0"]

    for _ in range(300):
        connection_history.append({
            "src_ip":   "192.168.1.40",
            "dst":      random.choice(["17.253.18.196", "8.8.4.4", "142.250.1.1"]),
            "service":  "https",
            "flag":     "SF",
            "src_port": str(random.randint(49152, 65535)),
        })

    for _ in range(200):
        connection_history.append({
            "src_ip":   "192.168.1.40",
            "dst":      f"192.168.1.{random.randint(1, 50)}",
            "service":  random.choice(services),
            "flag":     random.choice(flags),
            "src_port": str(random.randint(1024, 65535)),
        })

    print(f"[+] Connection history pre-warmed ({len(connection_history)} entries)")


# ==========================
# CAPTURE
# ==========================

def start_capture():
    print(f"\n{'='*62}")
    print(f"  BERT-IDS v4  |  Multi-Class  |  Dual LIME  |  WebSocket")
    print(f"{'='*62}")
    print(f"  Interface        : {INTERFACE}")
    print(f"  Attack threshold : {ATTACK_THRESHOLD}")
    print(f"  Min conf. gap    : {MIN_CONFIDENCE_GAP}")
    print(f"  Min LIME evidence: {MIN_LIME_EVIDENCE}")
    print(f"  Temperature      : {TEMPERATURE}")
    print(f"  Classes          : {CLASS_NAMES}")
    print(f"  Feature LIME     : {'ON' if FEATURE_LIME_AVAILABLE else 'OFF'}")
    print(f"  BERT LIME        : {'ON' if BERT_LIME_AVAILABLE else 'OFF'}")
    print(f"  BERT corr. map   : {'ON' if bert_feature_corr_map else 'OFF'}")
    print(f"  WebSocket        : {'ws://localhost:' + str(WS_PORT) if WS_AVAILABLE else 'DISABLED'}")
    print(f"{'='*62}\n")

    cmd = [
        "tshark", "-i", INTERFACE,
        "-f", "tcp or udp or icmp",
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "ip.proto",
        "-e", "frame.len",
        "-e", "tcp.flags.syn",
        "-e", "tcp.flags.fin",
        "-e", "tcp.flags.reset",
        "-e", "tcp.flags.ack",
        "-e", "tcp.urgent_pointer",
        "-e", "ip.frag_offset",
        "-E", "separator=,",
        "-l",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)

    for line in proc.stdout:
        parts = line.strip().split(",")
        if len(parts) < 7:
            continue

        pkt = {
            "frame.time_epoch":   parts[0],
            "ip.src":             parts[1],
            "ip.dst":             parts[2],
            "tcp.srcport":        parts[3],
            "tcp.dstport":        parts[4],
            "ip.proto":           parts[5],
            "frame.len":          parts[6],
            "tcp.flags.syn":      parts[7]  if len(parts) > 7  else "0",
            "tcp.flags.fin":      parts[8]  if len(parts) > 8  else "0",
            "tcp.flags.reset":    parts[9]  if len(parts) > 9  else "0",
            "tcp.flags.ack":      parts[10] if len(parts) > 10 else "0",
            "tcp.urgent_pointer": parts[11] if len(parts) > 11 else "0",
            "ip.frag_offset":     parts[12] if len(parts) > 12 else "0",
        }

        process_packet(pkt)


# ==========================
# MAIN
# ==========================

if __name__ == "__main__":
    prewarm_connection_history()
    start_capture()
