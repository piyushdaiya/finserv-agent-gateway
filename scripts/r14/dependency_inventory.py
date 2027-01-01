#!/usr/bin/env python3
"""Inventory exact module and license-file bytes; no automated legal opinion."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

def decode_stream(raw):
    decoder = json.JSONDecoder()
    raw = raw.strip()
    while raw:
        value, end = decoder.raw_decode(raw)
        if not isinstance(value, dict):
            raise ValueError("non-object module graph")
        yield value
        raw = raw[end:].lstrip()

def inventory(graph):
    result = []
    for item in decode_stream(graph.read_text()):
        if item.get("Main"):
            continue
        if item.get("Replace") or not item.get("Version") or not item.get("Path"):
            raise ValueError("unqualified module replacement or version")
        root = Path(item.get("Dir", ""))
        if not root.is_absolute() or not root.is_dir():
            raise ValueError("module directory absent: " + item["Path"])
        files = []
        for p in sorted(root.iterdir()):
            if p.is_file() and not p.is_symlink() and p.name.upper().startswith(
                ("LICENSE", "LICENCE", "COPYING", "NOTICE")
            ):
                files.append({"name": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
        result.append({"module": item["Path"], "version": item["Version"],
                       "sum": item.get("Sum"), "go_mod_sum": item.get("GoModSum"),
                       "license_files": files,
                       "review": "REVIEW_REQUIRED" if files else "LICENSE_FILE_NOT_FOUND_REVIEW_REQUIRED"})
    if not result:
        raise ValueError("empty dependency inventory")
    return {"schema": "r14-module-license-inventory/v1", "modules": result,
            "graph_sha256": hashlib.sha256(graph.read_bytes()).hexdigest(),
            "license_disposition": "HOLD_HUMAN_REVIEW"}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--graph",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    result=inventory(a.graph)
    with a.output.open("x") as f: json.dump(result,f,indent=2);f.write("\n")
    print("R14_DEPENDENCY_INVENTORY_MODULES="+str(len(result["modules"])))
    print("R14_LICENSE_REVIEW=HOLD_HUMAN_REVIEW")
    return 0
if __name__=="__main__":sys.exit(main())
