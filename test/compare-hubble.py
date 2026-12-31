#!/usr/bin/env python3
"""Compare what kguardian recorded with what Cilium's Hubble saw.

    test/compare-hubble.py [--seconds 120] [--namespace kguardian] [--show 10]

Needs a cluster with Cilium and Hubble, kguardian with its bundled database,
and a kubectl that may exec into both. It only reads. Hubble is recorded on
every node for the given time; then each connection it saw must be in
pod_traffic at the pod that made it and at the pod that got it, and each row
stored in that time must be one that Hubble saw, the same way round.

Exits 1 when something is missing or wrong.
"""

import argparse
import collections
import json
import subprocess
import sys
import time


def kubectl(*args, stdin=None):
    done = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"kubectl {' '.join(args[:6])}: {done.stderr.strip()}")
    return done.stdout


def end(flow, side):
    e, ip = flow.get(side) or {}, (flow.get("IP") or {}).get(side, "")
    labels = e.get("labels", [])
    kind = "pod" if e.get("pod_name") else "node" if any(
        label in ("reserved:host", "reserved:remote-node") for label in labels
    ) else "world"
    return (e.get("namespace", ""), e.get("pod_name", ""), ip, kind)


def record(seconds):
    """What Hubble saw: connections, and those refused, by (protocol, source, destination, port)."""
    pods = kubectl("-n", "kube-system", "get", "pod", "-l", "k8s-app=cilium", "-o", "name").split()
    print(f"recording {len(pods)} nodes for {seconds} s", file=sys.stderr)
    observe = ["timeout", str(seconds), "hubble", "observe", "-f", "-o", "json"]
    running = [
        subprocess.Popen(
            ["kubectl", "-n", "kube-system", "exec", p, "-c", "cilium-agent", "--", *observe],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        for p in pods
    ]
    seen, refused, first, last = {}, set(), None, None
    for line in _lines(running):
        flow = json.loads(line).get("flow") or {}
        l4 = flow.get("l4") or {}
        proto = next((p for p in ("TCP", "UDP") if p in l4), None)
        if not proto:
            continue
        at = flow["time"][:19]
        first, last = min(first or at, at), max(last or at, at)
        key = (proto, end(flow, "source"), end(flow, "destination"), l4[proto].get("destination_port"))
        if flow.get("verdict") == "DROPPED":
            refused.add(key)
        elif flow.get("verdict") == "FORWARDED":
            reply = flow.get("is_reply")
            seen.setdefault(key, set()).add(reply)
    if not seen:
        sys.exit("Hubble showed nothing: is it enabled?")
    return seen, refused, first, last


def _lines(running):
    # One after the other would let the pipes of the others fill up.
    import queue
    import threading

    lines = queue.Queue()

    def read(p):
        for line in p.stdout:
            lines.put(line)
        lines.put(None)

    for p in running:
        threading.Thread(target=read, args=(p,), daemon=True).start()
    left = len(running)
    while left:
        line = lines.get()
        if line is None:
            left -= 1
        elif line.startswith("{") and line.endswith("}\n"):
            yield line


def stored(namespace):
    sql = """SET default_transaction_read_only = on;
    SELECT row_to_json(t) FROM (SELECT pod_name, pod_namespace, pod_ip, pod_port, ip_protocol,
      traffic_type, traffic_in_out_ip, traffic_in_out_port, decision, time_stamp, peer_name
      FROM pod_traffic) t;
    SELECT json_build_object('service', svc_ip) FROM svc_details;"""
    psql = 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At'
    out = kubectl("-n", namespace, "exec", "-i", "deploy/kguardian-db", "--", "sh", "-c", psql, stdin=sql)
    rows = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    services = {r["service"] for r in rows if "service" in r}
    return [r for r in rows if "service" not in r], services


def place(rows, peer, port, own, services):
    """How the connection is recorded, or None."""
    side = "pod_port" if own else "traffic_in_out_port"
    there = [r for r in rows if r[side] == str(port)]
    if any(r["traffic_in_out_ip"] == peer[2] for r in there):
        return "exact"
    if peer[1] and any(r["peer_name"] == peer[1] for r in there):
        return "same pod, other address"
    if any(r["traffic_in_out_ip"] in services for r in there):
        return "by its Service's address"
    if any("/" in r["traffic_in_out_ip"] and r[side] in (str(port), "0") for r in rows):
        return "summarised"
    return None


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--seconds", type=int, default=120)
    args.add_argument("--namespace", default="kguardian", help="where kguardian runs")
    args.add_argument("--excluded", default="kguardian", help="the chart's controller.excludedNamespaces, by comma")
    args.add_argument("--show", type=int, default=10, help="how many of each kind to print")
    args = args.parse_args()

    seen, refused, first, last = record(args.seconds)
    time.sleep(40)  # What waits in the Controllers is posted.
    rows, services = stored(args.namespace)
    by_pod = collections.defaultdict(list)
    for r in rows:
        by_pod[r["pod_namespace"], r["pod_name"], r["ip_protocol"], r["traffic_type"]].append(r)

    excluded = set(args.excluded.split(","))
    count, wrong = collections.Counter(), collections.defaultdict(list)
    for key, replies in seen.items():
        proto, source, target, port = key
        if False not in replies:
            continue
        for own, me, peer in ((False, source, target), (True, target, source)):
            if not me[1] or me[0] in excluded:
                continue
            way = "INGRESS" if own else "EGRESS"
            how = place(by_pod[(*me[:2], proto, way)], peer, port, own, services)
            if not how and own and key in refused:
                how = "refused before it arrived"
            count[f"{way} {proto} {peer[3]}", how or "MISSING"] += 1
            if not how:
                wrong[f"missing: {way} {proto} {peer[3]}"].append(
                    f"{me[0]}/{me[1]} {'<-' if own else '->'} {peer[1] or peer[2]} port {port}")

    by_address = collections.defaultdict(set)
    for (proto, source, target, port), replies in seen.items():
        by_address[proto, source[2], target[2], port] |= replies
    for r in rows:
        if not first <= r["time_stamp"][:19] <= last or r["decision"] != "ALLOW":
            continue
        peer = r["traffic_in_out_ip"]
        if "/" in peer or peer in services:
            continue  # Hubble has the address behind it.
        out = r["traffic_type"] == "EGRESS"
        ends = (r["pod_ip"], peer) if out else (peer, r["pod_ip"])
        port = int(r["traffic_in_out_port" if out else "pod_port"] or 0)
        replies = by_address.get((r["ip_protocol"], *ends, port))
        verdict = "not seen by Hubble" if replies is None else "exact" if replies - {True} else "WRONG WAY ROUND"
        count[f"new rows {r['traffic_type']} {r['ip_protocol']}", verdict] += 1
        if verdict != "exact":
            wrong[f"{verdict}: {r['traffic_type']} {r['ip_protocol']}"].append(
                f"{r['pod_namespace']}/{r['pod_name']} {'->' if out else '<-'} {peer} port {port}")

    print(f"{first} to {last} UTC")
    for (what, how), n in sorted(count.items()):
        print(f"{n:6}  {what:30}  {how}")
    for what, all_of_it in sorted(wrong.items()):
        print(f"\n{what} ({len(all_of_it)})")
        for line in sorted(set(all_of_it))[: args.show]:
            print(f"  {line}")
    checked = sum(n for (what, _), n in count.items() if not what.startswith("new rows"))
    missing = sum(n for (_, how), n in count.items() if how == "MISSING")
    print(f"\n{checked - missing} of {checked} connections are recorded")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
