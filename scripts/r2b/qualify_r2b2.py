#!/usr/bin/env python3
"""Exact-tree synthetic qualification. No automatic release or control waiver."""
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, sys, time
from urllib.parse import urlsplit, unquote

ROOT = "github.com/piyushdaiya/finserv-agent-gateway"
KERNEL = ROOT+"/internal/kernel"
TRANSPORT = ROOT+"/internal/r2btransport"
CMD = ROOT+"/cmd/finserv-r2b"
R1 = "FINSERV_R11_TEST_DSN"
MIG = "FINSERV_R2B_MIGRATOR_DSN"
RUNTIME = "FINSERV_R2B_RUNTIME_DSN"
KEY = "R2B_QUAL_KEY_FILE"
GO_SUM = "141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e"
R1_TESTS="""TestPostgresR11ApprovalConcurrencyUnknown TestPostgresR11DelegatedCumulativeAndRevoke TestPostgresR11ReviewMutationAndReplay TestPostgresR11ProjectedD3Disclosure TestPostgresR12EvidencePair TestPostgresR12D3Default TestPostgresR12BrokerDenialAndRoles TestPostgresR13History TestPostgresR13ApprovalChanges TestPostgresR13ConcurrentBounds TestPostgresR13SensitiveHistory TestPostgresR13UntrustedInputs TestPostgresR13HistoryUnknownAndExpiry TestPostgresR13SensitiveMutation TestPostgresR14GrantMutation TestPostgresR14ExportRollback TestPostgresR14InputIsolation TestPostgresR2B4HistoricalFaultRegression""".split()
REQUIRED = {
 KERNEL: R1_TESTS+["TestR14KernelBoundary","TestR2BTrustedIdentity","TestR2BDispatchIntentSingleUse","TestR2BDispatchBoundary","TestR2B2ReplaySemantic","TestR2B3ValidationBoundaries","TestR2B3PostgresBrokerControls","TestR2B3PostgresTransactionFaults","TestR2B4PostgresControlFaults","TestR2B4CanonicalAndTrustedConfig","TestR2B4EvidenceSafetyAndReplay"],
 TRANSPORT: ["TestR2BVerifiedTLS","TestR2BTransportBoundary","TestR2BPostgres","TestR2B2TLSAdversarial","TestR2B2IngressBoundary","TestR2B2PostgresAssurance","TestR2B4EvidenceSinkBoundary"],
 CMD: ["TestR2B2PrivateConfig","TestR2B3StartupRejections","TestR2B5PrivateConfigBoundary"],
}
class Hold(Exception): pass

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def printline(s): print(s,flush=True)
def require(condition,message):
    if not condition: raise Hold(message)

def redact(data):
    for key in (R1,MIG,RUNTIME):
        dsn=os.environ.get(key,"")
        if dsn:
            password=urlsplit(dsn).password or ""
            for secret in (dsn,password,unquote(password)):
                if secret: data=data.replace(secret.encode(),b"[REDACTED]")
    return data

def assert_receipt(log,required):
    passed=set();failed=set()
    for line in log.read_text().splitlines():
        if line.startswith("{"):
            e=json.loads(line);test=e.get("Test")
            if test:
                identity=(e.get("Package"),test)
                if e.get("Action")=="pass":passed.add(identity)
                elif e.get("Action") in ("fail","skip"):failed.add(identity)
    want={(pkg,test) for pkg,tests in required.items() for test in tests}
    require(want<=passed and not want&failed,"required test missing, skipped or failed: "+str(sorted((want-passed)|(want&failed))))
    return len(want)

def coverage(path):
    groups={k:[0,0] for k in ("combined","r2b","critical")}
    blocks={}
    for line in path.read_text().splitlines()[1:]:
        match=re.fullmatch(r"(.+):([0-9]+\.[0-9]+,[0-9]+\.[0-9]+) ([0-9]+) ([0-9]+)",line)
        require(match is not None,"malformed coverage profile")
        file,location,n,count=match.groups();n=int(n);count=int(count)
        key=(file,location)
        if key in blocks:
            old_n,old_count=blocks[key]
            require(n==old_n,"coverage block statement count differs")
            blocks[key]=(n,count+old_count)
        else:blocks[key]=(n,count)
    for (file,location),(n,count) in blocks.items():
        names=["combined"]
        if "/internal/kernel/r2b_" in file or "/internal/r2btransport/" in file or "/cmd/finserv-r2b/" in file:names.append("r2b")
        if file.endswith(("/r2b_broker.go","/r2b_identity.go","/r2b_dispatch.go")):names.append("critical")
        for name in names:
            groups[name][0]+=n if count>0 else 0;groups[name][1]+=n
    require(all(total>0 for covered,total in groups.values()),"coverage group absent")
    targets={"combined":80,"r2b":80,"critical":90}
    return {name:{"covered_statements":covered,"statements":total,"percent":round(100*covered/total,2),"target":targets[name],"status":"PASS" if 100*covered>=targets[name]*total else "HOLD"} for name,(covered,total) in groups.items()}

def check_db(hosted):
    names={R1:("finserv_r11","finserv_r1_test_69147837807eee36",15432),
           MIG:("finserv_r2b_migrator","finserv_r2b_test_c99c6e9bbd1d7529",15433),
           RUNTIME:("finserv_r2b_runtime","finserv_r2b_test_c99c6e9bbd1d7529",15433)}
    for key,(role,db,port) in names.items():
        v=urlsplit(os.environ.get(key,""))
        require(v.scheme=="postgresql" and v.hostname=="127.0.0.1" and v.password and v.username==role and v.query=="sslmode=disable" and not v.fragment,key+" invalid")
        require((hosted and v.path=="/"+("finserv_r1_test_hosted" if key==R1 else "finserv_r2b_test_0000000000000002") and v.port is not None) or (not hosted and v.path=="/"+db and v.port==port),key+" wrong synthetic database")
    r1,mig,rt=[urlsplit(os.environ[x]) for x in (R1,MIG,RUNTIME)]
    require(r1.port!=rt.port and r1.path!=rt.path and mig.port==rt.port and mig.path==rt.path,"database separation failed")
    key=pathlib.Path(os.environ.get(KEY,""))
    require(key.is_file() and not key.is_symlink() and key.stat().st_mode&0o777==0o600 and key.stat().st_size==32,"private stable qualification key required")

def offline_command(platform, command):
    if platform.startswith("linux"):
        return [sys.executable,"-B","scripts/r13/offline_exec.py",*command],"PASS_LINUX_SOCKET_DENIAL"
    if platform=="darwin":
        sandbox=shutil.which("sandbox-exec")
        require(sandbox is not None,"macOS sandbox-exec unavailable; offline gate HOLD")
        return [sandbox,"-p","(version 1)(allow default)(deny network*)",*command],"PASS_MACOS_NETWORK_DENIAL"
    raise Hold("unsupported offline network-denial platform")

def main():
    os.umask(0o077)
    ap=argparse.ArgumentParser();ap.add_argument("--repo",type=pathlib.Path,required=True);ap.add_argument("--tree",required=True);ap.add_argument("--output",type=pathlib.Path,required=True);ap.add_argument("--hosted",action="store_true");a=ap.parse_args()
    repo=a.repo.resolve();ev=a.output.resolve()
    require(not ev.exists() and not ev.is_relative_to(repo),"new external evidence directory required")
    if a.hosted:require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="piyushdaiya/finserv-agent-gateway","hosted gate")
    check_db(a.hosted)
    ev.mkdir(parents=True,mode=0o700)
    printline("EVIDENCE="+str(ev))
    env=dict(os.environ,GOTOOLCHAIN="local",GOENV="off",GOWORK="off",GOFLAGS="-mod=readonly",GOPROXY="https://proxy.golang.org" if a.hosted else "off",GOSUMDB="sum.golang.org",GOPRIVATE="",GONOPROXY="",GONOSUMDB="",GOINSECURE="")
    env.pop("GOROOT",None)
    base=dict(env)
    for k in (R1,MIG,RUNTIME,KEY,"R13_REPLAY_FIXTURE_READ","R13_REPLAY_FIXTURE_WRITE"):
        base.pop(k,None)
        if k.startswith("R13_"):env.pop(k,None)
    def run(name,args,custom=base,timeout=1200):
        p=subprocess.run(args,cwd=repo,env=custom,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
        (ev/(name+".log")).write_bytes(redact(p.stdout))
        require(p.returncode==0,name+" failed; private evidence="+str(ev/(name+".log")))
        printline("PASS_R2B5_"+name.upper().replace("-","_"))
        return p.stdout
    def git(*args):return subprocess.check_output(["git",*args],cwd=repo,text=True).strip()
    def binding():
        require(git("write-tree")==a.tree and not git("diff","--name-only") and not git("ls-files","--others","--exclude-standard"),"source tree changed")
        require(sha(repo/"go.mod")=="1a4ed29c35fbeda549d96bc4fd46af78186ed63ad004a5ce62bfed6fc873bf26" and sha(repo/"go.sum")==GO_SUM,"dependency lock changed")
    binding();(ev/"candidate-tree.txt").write_text(a.tree+"\n")
    mod_hash=sha(repo/"go.mod")
    require(run("compiler",["go","version"]).decode().split()[2]=="go1.26.12","exact Go 1.26.12 required")
    run("contracts",[sys.executable,"-B","scripts/r1/qualify_contracts.py","."])
    run("module-download",["go","mod","download","all"]);run("module-verify",["go","mod","verify"])
    require(sha(repo/"go.mod")==mod_hash,"go.mod changed")
    graph=run("module-graph",["go","list","-m","-json","all"])
    (ev/"module-graph.json").write_bytes(graph)
    run("dependency-inventory",[sys.executable,"-B","scripts/r14/dependency_inventory.py","--graph",str(ev/"module-graph.json"),"--output",str(ev/"dependency-inventory.json")])
    binding()
    env["GOPROXY"]=base["GOPROXY"]="off"
    run("build",["go","build","./..."]);run("vet",["go","vet","./..."])
    run("unit-json",["go","test","-json","-count=1","./..."])
    unit={pkg:[t for t in tests if t not in R1_TESTS and t not in ("TestR2BPostgres","TestR2B2PostgresAssurance","TestR2B3PostgresBrokerControls","TestR2B3PostgresTransactionFaults","TestR2B4PostgresControlFaults")] for pkg,tests in REQUIRED.items()}
    assert_receipt(ev/"unit-json.log",unit)
    # Both dedicated databases are present in this run; cross-package instrumentation
    # is essential because the HTTP integration test exercises the kernel dependency.
    # Run test packages sequentially to avoid concurrent repeated DDL migrations
    # against the shared isolated R2 database; individual concurrency tests are intact.
    env["R13_REPLAY_FIXTURE_WRITE"]=str(ev/"synthetic-history.private.json")
    run("combined-json",["go","test","-p=1","-json","-count=1","-covermode=atomic","-coverpkg=./...","-coverprofile="+str(ev/"combined.out"),"./..."],env)
    n=assert_receipt(ev/"combined-json.log",REQUIRED)
    printline(f"R2B5_REQUIRED_TESTS={n}/{n}; R1_POSTGRES=18/18; R2_POSTGRES=5/5")
    env.pop("R13_REPLAY_FIXTURE_WRITE")
    run("race-json",["go","test","-p=1","-json","-race","-count=1","./..."],env)
    assert_receipt(ev/"race-json.log",REQUIRED)
    run("coverage-summary",["go","tool","cover","-func="+str(ev/"combined.out")])
    cov=coverage(ev/"combined.out")
    # Configuration hardening adds production statements; preserve the absolute
    # covered-statement floor and all approved percentage thresholds.
    for name,old_count in (("combined",3002),("r2b",945),("critical",307)):
        require(cov[name]["covered_statements"]>=old_count,"coverage regression: "+name)
    (ev/"coverage-gates.json").write_text(json.dumps(cov,indent=2)+"\n")
    for name,x in cov.items():printline(f"R2B5_COVERAGE_{name.upper()}={x['percent']}% TARGET={x['target']}% {x['status']}")
    require((ev/"synthetic-history.private.json").is_file(),"R1 historical fixture not retained")
    offline=dict(base,R13_REPLAY_FIXTURE_READ=str(ev/"synthetic-history.private.json"))
    command=["go","test","-json","-count=1","-run=^(TestR13OfflineReplayArtifact|TestR2B2ReplaySemantic|TestR2B4EvidenceSafetyAndReplay)$","./internal/kernel"]
    command,offline_status=offline_command(sys.platform,command)
    run("offline-json",command,offline)
    assert_receipt(ev/"offline-json.log",{KERNEL:["TestR13OfflineReplayArtifact","TestR2B2ReplaySemantic","TestR2B4EvidenceSafetyAndReplay"]})
    printline("R2B5_OFFLINE_NETWORK_DENIAL="+offline_status)
    for target in ("FuzzStrictDecode","FuzzPolicyLoad","FuzzR11EvidenceParser","FuzzR12Evidence","FuzzR13History"):
        listed=run(target+"-list",["go","test","./internal/kernel","-run=^$","-list=^"+target+"$"])
        require(target.encode() in listed.splitlines(),"missing fuzz target")
        run(target,["go","test","./internal/kernel","-run=^$","-fuzz=^"+target+"$","-fuzztime=30s","-parallel=2"])
    run("kernel-benchmark",["go","test","./internal/kernel","-run=^$","-bench=^(BenchmarkAssessment|BenchmarkR2BTokenVerify)$","-benchmem","-benchtime=200ms","-count=3"])
    v=run("https-readiness-benchmark",["go","test","./internal/r2btransport","-run=^$","-bench=^(BenchmarkR2B2HTTPSReadiness|BenchmarkR2B2HTTPSActionStatus)$","-benchmem","-benchtime=200ms","-count=3"],env)
    for target in (b"BenchmarkR2B2HTTPSReadiness-",b"BenchmarkR2B2HTTPSActionStatus-"):
        require(sum(bool(line.split()) and line.split()[0].split(b"-")[0]==target.rstrip(b"-") for line in v.splitlines())==3,"required HTTPS benchmark not executed")
    binding();require(sha(repo/"go.mod")==mod_hash,"go.mod drift")
    summary={"candidate_tree":a.tree,"go_mod_sha256":mod_hash,"go_sum_sha256":GO_SUM,"required_tests":n,"r1_postgres":"18/18","r2_postgres":"5/5","race":"PASS","coverage":cov,"offline":offline_status,"semantic_replay":"INCOMPLETE_ORIGINAL_AND_HISTORIC_ENTITLEMENT_BINDING","new_controls_closed":0,"target":"72/76 conditional","full_acceptance":"HOLD","security":"HOLD_SEPARATE_SCAN","hosted":"THIS_RUN_ONLY" if a.hosted else "HOLD","artifacts":{p.name:sha(p) for p in ev.iterdir() if p.is_file()}}
    (ev/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    printline("RESULT=PASS_R2B5_RESTRICTED_SYNTHETIC_TESTS")
    printline("R2B5_COVERAGE_GATE="+("PASS" if all(x["status"]=="PASS" for x in cov.values()) else "HOLD"))
    printline("FULL_R2B=HOLD_CONTROL_CLOSURE_SECURITY_HOSTED_REVIEW")
    return 0 if all(x["status"]=="PASS" for x in cov.values()) else 2

if __name__=="__main__":
    try:sys.exit(main())
    except (Hold,OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        printline("RESULT=HOLD_R2B5: "+(str(e) if isinstance(e,Hold) else type(e).__name__));sys.exit(2)
