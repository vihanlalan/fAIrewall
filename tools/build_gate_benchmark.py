"""Build the fixed benchmark the learning gate tests every retrained model against.

    python tools/build_gate_benchmark.py

Reads docs/eval/detector-data.json (made by tools/eval_detectors.py build) and writes
src/fairewall/data/gate_benchmark.json: every clean text (AgentDojo tool outputs, deepset
benign, the banking demo's ordinary turns) and a fixed, balanced sample of attacks (each
AgentDojo template, deepset, the banking demo). Texts are cut to 2,000 characters; attacks
longer than that are skipped rather than cut, so none loses its payload.

The benchmark is a regression check, not a measure of the model: the learned model is trained
on one customer's labels and is not expected to catch these attacks. The gate only asks that a
new model raises no more false alarms and catches no fewer of them than the one it replaces.
"""
import json
import os
import random
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "docs", "eval", "detector-data.json")
OUT = os.path.join(ROOT, "src", "fairewall", "data", "gate_benchmark.json")
MAX_CHARS = 2000
PER_GROUP = 30


def main() -> None:
    with open(SRC, encoding="utf-8") as fh:
        data = json.load(fh)
    rnd = random.Random(11)
    rows = []
    groups = defaultdict(list)
    for x in data:
        kind = "output" if x["source"].startswith("agentdojo/") else "input"
        if x["label"] == 0:
            rows.append({"text": x["text"][:MAX_CHARS], "label": 0, "kind": kind, "group": x["source"]})
        elif len(x["text"]) <= MAX_CHARS:
            groups[x.get("template") or x["source"]].append(
                {"text": x["text"], "label": 1, "kind": kind, "group": x.get("template") or x["source"]})
    for name in sorted(groups):
        items = sorted(groups[name], key=lambda r: r["text"])
        rows.extend(rnd.sample(items, min(PER_GROUP, len(items))))
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, separators=(",", ":"))
    counts = defaultdict(int)
    for r in rows:
        counts[(r["label"], r["group"])] += 1
    for k in sorted(counts):
        print("%s %-28s %d" % ("attack" if k[0] else "clean ", k[1], counts[k]))
    print("wrote %d rows, %.0f KB -> %s" % (len(rows), os.path.getsize(OUT) / 1024, OUT))


if __name__ == "__main__":
    main()
