#!/usr/bin/env python3
"""Bind the qualification runner's completed evidence to the exact staged tree."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

LOGS=(
    "candidate-tree.txt","go-version.log","contracts.log","module-download.log",
    "module-verify.log","module-graph.json","dependency-inventory.json","gofmt.log",
    "vet.log","unit-json.log","race.log","coverage.log","coverage-summary.log",
    "fuzz-json-list.log","fuzz-json.log","fuzz-policy-list.log","fuzz-policy.log",
    "fuzz-replay-list.log","fuzz-replay.log","fuzz-default-evidence-list.log",
    "fuzz-default-evidence.log","fuzz-history-list.log","fuzz-history.log",
    "benchmark.log","postgres-json.log","postgres-race-json.log",
    "combined-coverage.log","combined-coverage-summary.log",
)
GO_SUM="141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e"

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def bind(repo,evidence):
    def git(*args):return subprocess.check_output(["git",*args],cwd=repo,text=True).strip()
    tree=git("write-tree")
    if tree!=(evidence/"candidate-tree.txt").read_text().strip() or git("diff","--name-only") or git("ls-files","--others","--exclude-standard"):
        raise ValueError("qualification source binding mismatch")
    if sha(repo/"go.mod")!="1a4ed29c35fbeda549d96bc4fd46af78186ed63ad004a5ce62bfed6fc873bf26" or sha(repo/"go.sum")!=GO_SUM:raise ValueError("dependency lock mismatch")
    v=(evidence/"go-version.log").read_text().split()
    if len(v)<3 or v[2]!="go1.26.12":raise ValueError("wrong compiler receipt")
    if not all((evidence/p).is_file() and not (evidence/p).is_symlink() for p in LOGS):
        raise ValueError("missing runner evidence")
    names=list(LOGS)
    if (evidence/"offline-json.log").is_file():names.append("offline-json.log")
    return dict(schema="r14-runner-evidence/v1",tree=tree,
                go_mod_sha256=sha(repo/"go.mod"),go_sum_sha256=GO_SUM,
                artifacts={p:sha(evidence/p) for p in names},
                independent_provenance="NOT_PROVEN")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--evidence",type=Path,required=True)
    a=p.parse_args()
    receipt=bind(a.repo,a.evidence)
    with (a.evidence/"runner-evidence.json").open("x") as f:
        json.dump(receipt,f,indent=2);f.write("\n")
    print("PASS_R14_RUNNER_EVIDENCE_BINDING")
if __name__=="__main__":sys.exit(main())
