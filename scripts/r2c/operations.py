#!/usr/bin/env python3
"""Private operational qualification helper; never deploys or publishes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit, unquote

MODULE = "github.com/piyushdaiya/finserv-agent-gateway"
TEST = "TestR2CProcessRestart"
SENSITIVE = ("FINSERV_R11_TEST_DSN", "FINSERV_R2B_MIGRATOR_DSN", "FINSERV_R2B_RUNTIME_DSN", "R2B_QUAL_KEY_FILE")
class Hold(Exception):
    pass

def need(value, message):
    if not value:
        raise Hold(message)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def write_json(p, value):
    p.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def scrub(data, env):
    for name in SENSITIVE[:3]:
        dsn = env.get(name, "")
        if dsn:
            password = urlsplit(dsn).password or ""
            for value in (dsn, password, unquote(password)):
                if value:
                    data = data.replace(value.encode(), b"[REDACTED]")
    return data

def goenv(cache):
    env = dict(os.environ, GOTOOLCHAIN="local", GOENV="off", GOWORK="off",
               GOFLAGS="-mod=readonly", GOPROXY="off", GOSUMDB="sum.golang.org",
               GOMODCACHE=str(cache), GOPRIVATE="", GONOPROXY="", GONOSUMDB="", GOINSECURE="")
    env.pop("GOROOT", None)
    env.pop("FINSERV_R2C_BINARY", None)
    return env

def cleanenv(env):
    return {k:v for k,v in env.items() if k not in SENSITIVE and not k.startswith("R13_REPLAY_FIXTURE_")}

def run(repo, evidence, name, args, env, timeout=600):
    p = subprocess.run(args, cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    (evidence/(name+".log")).write_bytes(scrub(p.stdout, env))
    need(p.returncode == 0, name+" failed; private log retained")
    print("PASS_R2C_"+name.upper().replace("-","_"), flush=True)
    return p.stdout

def stream(data):
    raw = data.decode()
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(raw):
        while offset < len(raw) and raw[offset].isspace():
            offset += 1
        if offset == len(raw):
            break
        value, offset = decoder.raw_decode(raw, offset)
        yield value

def notice_path(src, dst, prefix):
    need(src.is_file() and not src.is_symlink(), "invalid license file")
    target = dst/prefix/src.name
    need(target.resolve().is_relative_to(dst.resolve()) and not target.exists(), "license collision")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(src.read_bytes())
    return {"path":target.relative_to(dst).as_posix(), "sha256":sha(target)}

def package(repo, ev, cache, tree, inventory, env):
    base = cleanenv(env)
    reproducible = dict(base, CGO_ENABLED="0")
    pack = ev/"private-distribution"
    pack.mkdir(mode=0o700)
    binary = pack/"finserv-r2b"
    repeat = ev/"rebuild"
    for name,path in (("binary-build",binary),("binary-rebuild",repeat)):
        run(repo,ev,name,["go","build","-trimpath","-buildvcs=false","-o",str(path),"./cmd/finserv-r2b"],reproducible)
    need(sha(binary)==sha(repeat),"reproducible binary digest mismatch")
    repeat.unlink()
    # Package graph from actual production-binary compilation settings; no tests.
    deps = list(stream(run(repo,ev,"linked-packages",["go","list","-deps","-json","./cmd/finserv-r2b"],reproducible)))
    allowed = {(r["module"],r["version"]):r for r in inventory}
    selected = set()
    for d in deps:
        m = d.get("Module")
        if m and not m.get("Main"):
            key = (m["Path"],m["Version"])
            need(key in allowed and not m.get("Replace"),"unreviewed linked module")
            selected.add(key)
    need(bool(selected), "linked dependency inventory empty")
    # Include all 15 reviewed root notices, not just linked modules.
    graph = list(stream(run(repo,ev,"package-module-graph",["go","list","-m","-json","all"],base)))
    full = {(r["Path"],r["Version"]):r for r in graph if not r.get("Main")}
    need(set(full)==set(allowed),"module inventory drift")
    notes=[]
    for key,row in sorted(allowed.items()):
        d = Path(full[key]["Dir"]).resolve()
        need(d.is_relative_to(cache.resolve()),"module escaped authorized cache")
        prefix = Path("third-party")/key[0]/key[1]
        for lic in row["license_files"]:
            f=d/lic["name"]
            need(sha(f)==lic["sha256"],"reviewed license digest drift")
            notes.append(notice_path(f,pack,prefix))
        # Preserve nested licensing notices when present; they still require review.
        for f in sorted(d.rglob("*")):
            if f.parent==d or f.is_symlink() or not f.is_file():
                continue
            if f.name.upper().startswith(("LICENSE","LICENCE","COPYING","NOTICE","PATENTS")):
                notes.append(notice_path(f,pack,prefix/f.relative_to(d).parent))
    goroot = Path(run(repo,ev,"goroot",["go","env","GOROOT"],base).decode().strip())
    for name in ("LICENSE","PATENTS"):
        notes.append(notice_path(goroot/name,pack,Path("toolchain")))
    vendor=goroot/"src/vendor"
    if vendor.is_dir():
        for f in sorted(vendor.rglob("*")):
            if f.is_file() and not f.is_symlink() and f.name.upper().startswith(("LICENSE","LICENCE","COPYING","NOTICE","PATENTS")):
                notes.append(notice_path(f,pack,Path("toolchain/vendor")/f.relative_to(vendor).parent))
    notes.append(notice_path(repo/"scripts/r2c/Apache-2.0.txt",pack,Path("third-party")))
    buildinfo=run(repo,ev,"binary-build-info",["go","version","-m",str(binary)],base).decode()
    actual=set()
    for line in buildinfo.splitlines():
        fields=line.strip().split("\t")
        if fields[0]=="dep":
            need(len(fields)>=3,"malformed binary dependency")
            actual.add((fields[1],fields[2]))
        need(fields[0]!="=>","binary module replacement forbidden")
    need(actual==selected,"binary metadata and compiled package module inventory differ")
    (pack/"NOTICE-REVIEW.txt").write_text(
        "PRIVATE SYNTHETIC QUALIFICATION ONLY. No public redistribution or release.\n"
        "Reviewed root notices for all 15 modules, nested notice discovery, and Go toolchain notices included.\n"
        "YAML uses file-specific MIT AND Apache-2.0; retain upstream NOTICE and full Apache text.\n"
        "Nested/file-level obligations, toolchain provenance and final product licensing remain review gates.\n")
    # A runtime pack alone intentionally does not contain credentials, DB backups or config.
    write_json(pack/"inventory.json",{"schema":"r2c-private-build/v1","candidate_tree":tree,"binary_sha256":sha(binary),
              "go_mod_sha256":sha(repo/"go.mod"),"go_sum_sha256":sha(repo/"go.sum"),
              "same_host_rebuild":"IDENTICAL","linked_modules":[dict(module=k[0],version=k[1]) for k in sorted(selected)],
              "all_reviewed_modules":len(allowed),"notices":notes,
              "distribution":"HOLD_FINAL_LICENSE_AND_PROVENANCE"})
    write_json(ev/"package-hashes.json",{str(p.relative_to(pack)):sha(p) for p in sorted(pack.rglob("*")) if p.is_file()})
    print("PASS_R2C_PRIVATE_BINARY_AND_NOTICE_INVENTORY",flush=True)
    return binary

METRICS = re.compile(r"R2C_METRICS requests=(\d+) denied=(\d+) unknown=(\d+) adapter_calls=(\d+) adapter_mutations=(\d+) initial_ready_ms=(\d+) restart_ready_ms=(\d+) max_request_ms=(\d+)")
FIELDS=("requests","denied","unknown","adapter_calls","adapter_mutations","initial_ready_ms","restart_ready_ms","max_request_ms")
def process_receipt(data):
    events=[json.loads(line) for line in data.decode().splitlines() if line.startswith("{")]
    selected=[e for e in events if e.get("Package")==MODULE+"/internal/r2btransport" and e.get("Test")==TEST]
    need(sum(e.get("Action")=="pass" for e in selected)==1 and not any(e.get("Action") in ("fail","skip") for e in selected),"restart test absent or skipped")
    measures=[METRICS.search(e.get("Output","")) for e in selected if e.get("Action")=="output"]
    measures=[m for m in measures if m]
    need(len(measures)==1,"operational measurement missing")
    out=dict(zip(FIELDS,map(int,measures[0].groups())))
    need(out["adapter_calls"]==2 and out["adapter_mutations"]==1 and out["unknown"]==2 and out["denied"]==4 and out["requests"]==13, "operational counts mismatch")
    return out

def qualify(repo, ev, cache, tree, inventory):
    env=goenv(cache)
    ev.mkdir(mode=0o700)
    # Reuse the exact existing qualification implementation (not a smaller substitute).
    script=repo/"scripts/r2b/qualify_r2b2.py"
    p=subprocess.run([sys.executable,"-B",str(script),"--repo",str(repo),"--tree",tree,
                      "--output",str(ev/"historical")],cwd=repo,env=env)
    need(p.returncode==0,"historical qualification HOLD")
    prior=json.loads((ev/"historical/summary.json").read_text())
    need(prior["candidate_tree"]==tree and prior["required_tests"]==39 and prior["r1_postgres"]=="18/18" and
         prior["r2_postgres"]=="5/5" and all(v["status"]=="PASS" for v in prior["coverage"].values()), "historical qualification mismatch")
    binary=package(repo,ev,cache,tree,inventory,env)
    # Both runs must execute (not skip) the real subprocess restart test.
    live=dict(env,FINSERV_R2C_BINARY=str(binary))
    runs={}
    for label,extra in (("process-restart",[]),("process-restart-race-harness",["-race"])):
        data=run(repo,ev,label,["go","test","-p=1","-json","-count=1",*extra,"-run=^"+TEST+"$","./internal/r2btransport"],live,300)
        runs[label]=process_receipt(data)
    write_json(ev/"operations.json",{"schema":"r2c-operational-receipts/v1","tree":tree,"restart":runs,
              "backup_restore":"HOLD_SEPARATE_TARGET_AUTHORIZATION_AND_RESTORE_TEST",
              "security":"HOLD_NEW_TREE_SCANS","hosted":"HOLD_NEW_TREE_CI_AND_REVIEW",
              "residual_controls_open":13,"newly_closed":0,
              "release":"HOLD_RESTRICTED_SYNTHETIC_CANDIDATE"})
    print("RESULT=PASS_R2C_LOCAL_RESTART_AND_PACKAGING_NOT_FULL_ACCEPTANCE",flush=True)
    print("FULL_R2C=HOLD_BACKUP_RESTORE_SECURITY_HOSTED_REVIEW; OPEN_CONTROLS=13",flush=True)
