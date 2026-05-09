# Probe lab simulator for wireshark_bert_ids_v3.py
#
# Generates a bounded TCP port/host sweep. The IDS Probe heuristic watches
# for one LAN source contacting multiple hosts, services, or ports in a short
# time window, so this sends SYN probes across a small target range.

import os
import time

from scapy.all import IP, TCP, RandShort, conf, send


SOURCE = os.getenv("IDS_PROBE_SOURCE", "10.10.10.60")
TARGET_PREFIX = os.getenv("IDS_PROBE_TARGET_PREFIX", "192.168.1.")
TARGET_START = int(os.getenv("IDS_PROBE_TARGET_START", "1"))
TARGET_END = int(os.getenv("IDS_PROBE_TARGET_END", "12"))
INTERFACE = os.getenv("IDS_INTERFACE", "en0")
DELAY = float(os.getenv("IDS_PROBE_DELAY", "0.005"))
REPEATS = int(os.getenv("IDS_PROBE_REPEATS", "1"))

PORTS = [
    int(port)
    for port in os.getenv(
        "IDS_PROBE_PORTS",
        "21,22,23,25,53,80,110,139,143,389,443,445,3389,8080",
    ).split(",")
    if port.strip()
]


def probe_sweep():
    conf.verb = 0
    targets = [
        f"{TARGET_PREFIX}{host}"
        for host in range(TARGET_START, TARGET_END + 1)
    ]

    print(
        "Sending bounded Probe sweep: "
        f"source={SOURCE}, targets={targets[0]}..{targets[-1]}, "
        f"ports={PORTS}, repeats={REPEATS}, iface={INTERFACE}"
    )

    sent = 0
    for _ in range(REPEATS):
        for target in targets:
            for port in PORTS:
                pkt = (
                    IP(src=SOURCE, dst=target)
                    / TCP(sport=RandShort(), dport=port, flags="S")
                )
                send(pkt, iface=INTERFACE, verbose=False)
                sent += 1
                time.sleep(DELAY)

    print(f"Done. Sent {sent} probe packets.")


if __name__ == "__main__":
    probe_sweep()
