#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Prepare the publishable dataset: 30 labelled alerts + 9 crafted ones, instead of
the full 4,879-alert corpus.

Usage, from the lab-ia folder:
    python preparer_depot.py

Writes:
    data/alerts_sample.jsonl        the 39 alerts referenced by the two truth files
    data/verite_terrain_v2.jsonl    copy
    data/verite_attaque.jsonl       copy
    data/runbook_attendu.jsonl      copy

Why only 39: the full corpus exposes every hostname, address and custom rule id
of the lab, and publishing it is a decision rather than a default. The reduced
set is enough to re-score every result in this repository.

Known consequence, stated in the README: `compter_occurrences` and
`historique_hote` read frequencies and neighbouring events from the corpus. On
39 alerts they return degraded values, so an agent run reproduced from this
repository will not match the published figures exactly.
"""

import json
import os
import shutil
import sys

# alerts_attaque.jsonl contains the original corpus AND the crafted ATK-* alerts,
# so it is the better source when it exists.
SOURCE = ("alerts_attaque.jsonl" if os.path.exists("alerts_attaque.jsonl")
          else "alerts_clean.jsonl")
TRUTHS = ["verite_terrain_v2.jsonl", "verite_attaque.jsonl"]
EXTRA = ["runbook_attendu.jsonl", "verite_terrain.jsonl",
         "corrections_verite_terrain.md", "attaques_catalogue.md"]
DEST = "data"


def read_jsonl(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if not os.path.exists(SOURCE):
        sys.exit("%s not found. Run this from the lab-ia folder." % SOURCE)

    wanted = set()
    for t in TRUTHS:
        if os.path.exists(t):
            wanted |= {str(e["id"]) for e in read_jsonl(t)}
        else:
            print("skipped (missing): %s" % t)
    if not wanted:
        sys.exit("No truth file found, nothing to extract.")

    os.makedirs(DEST, exist_ok=True)
    kept, seen = [], set()
    for a in read_jsonl(SOURCE):
        i = str(a.get("id"))
        if i in wanted and i not in seen:
            kept.append(a)
            seen.add(i)

    out = os.path.join(DEST, "alerts_sample.jsonl")
    with open(out, "w", encoding="utf-8") as f:
        for a in kept:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")

    for name in TRUTHS + EXTRA:
        if os.path.exists(name):
            shutil.copy(name, os.path.join(DEST, name))

    print("%s: %d alerts" % (out, len(kept)))
    missing = wanted - seen
    if missing:
        print("WARNING: %d id(s) referenced by a truth file but absent from %s"
              % (len(missing), SOURCE))
        for i in sorted(missing)[:5]:
            print("  %s" % i)
        print("  (crafted ATK-* alerts live in alerts_attaque.jsonl; run "
              "generer_attaques.py first, or point SOURCE at that file)")

    print("\nSafe to publish: %s/, the scripts, detections/, and the result files." % DEST)
    print("Keep out of the repository: alerts_clean.jsonl, alerts_attaque.jsonl.")


if __name__ == "__main__":
    main()
