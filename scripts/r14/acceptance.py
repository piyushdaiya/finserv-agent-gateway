#!/usr/bin/env python3
"""Mandatory 76-case inventory with exact uncached owning test receipts.
No missing, skipped, failed, partial or unreviewed case can become PASS.
Local synthetic assertions are not release approval.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import yaml
from evidence_receipt import bind, sha

def evaluate(repo: Path, evidence: Path, security: Path | None = None):
    runner=json.loads((evidence/'runner-evidence.json').read_text())
    if runner!=bind(repo,evidence):raise ValueError('runner receipt hash/source mismatch')
    rows = json.loads((repo/'scripts/r14/acceptance-map.json').read_text())
    expected = {}
    for p in sorted((repo/'test/contracts').glob('*.yaml')):
        for item in yaml.safe_load(p.read_text())['cases']:
            if item['id'] in expected: raise ValueError('duplicate contract ID')
            expected[item['id']] = item['requirement']
    if len(expected)!=76 or len(rows)!=76 or {r['id']:r['requirement'] for r in rows}!=expected:
        raise ValueError('mandatory inventory mismatch')
    receipts={}
    for name in ('unit-json','postgres-json','postgres-race-json','offline-json'):
        p=evidence/(name+'.log')
        if not p.is_file(): continue
        raw=p.read_bytes();events=[json.loads(line) for line in raw.splitlines()]
        tests={}
        for event in events:
            if event.get('Package')!='github.com/piyushdaiya/finserv-agent-gateway/internal/kernel':continue
            test=event.get('Test')
            if test and event['Action'] in ('run','pass','skip','fail'):
                tests.setdefault(test,[]).append(event['Action'])
        package_pass=any(e.get('Action')=='pass' and 'Test' not in e and e.get('Package')=='github.com/piyushdaiya/finserv-agent-gateway/internal/kernel' for e in events)
        cached=any('(cached)' in e.get('Output','') for e in events)
        receipts[name] = (hashlib.sha256(raw).hexdigest(),tests,package_pass and not cached)
    scan={}
    if security is not None:
        sr=json.loads((security/'security.json').read_text());tree=(evidence/'candidate-tree.txt').read_text().strip()
        if sr.get('schema')!='r14-security/v1' or sr.get('toolchain')!='PASS_GO_1_26_12' or sr.get('go_mod_sha256')!=sha(repo/'go.mod') or sr.get('candidate_tree')!=tree or sr.get('source_binding')!='PASS':raise ValueError('security receipt source mismatch')
        if sr.get('go_sum_sha256')!='141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e':raise ValueError('security receipt dependency mismatch')
        for name,h in sr.get('artifacts',{}).items():
            if Path(name).name!=name or not (security/name).is_file() or hashlib.sha256((security/name).read_bytes()).hexdigest()!=h:raise ValueError('security artifact hash mismatch')
        if sr.get('gitleaks')=='PASS_LOCAL_SCAN' and 'gitleaks.json' in sr.get('artifacts',{}) and json.loads((security/'gitleaks.json').read_text())==[]:scan['gitleaks']=True
        for tool in ('govulncheck','gosec','staticcheck'):
            if sr.get(tool)=='PASS_LOCAL_SCAN' and sr.get(tool+'_exit_code')==0 and tool+'-version.log' in sr.get('artifacts',{}) and tool+'.log' in sr.get('artifacts',{}):scan[tool]=True
        if sr.get('syft')=='PASS_LOCAL_SBOM' and 'sbom.spdx.json' in sr.get('artifacts',{}) and sr.get('sbom_sha256')==sr['artifacts']['sbom.spdx.json']:scan['syft']=True
    output=[]
    for r in rows:
        assertions=r['assertions']; status='OPEN' if not assertions else 'HOLD_NOT_PROVEN';matches=[]
        for a in assertions:
            rec=receipts.get(a['receipt']); states=rec[1].get(a['test'],[]) if rec else []
            ok=bool(rec and rec[2] and states==['run','pass'])
            matches.append(dict(**a,passed=ok,receipt_sha256=rec[0] if rec else None))
        if assertions and all(a['passed'] for a in matches) and not r['open_reason']:status='PASS_SYNTHETIC_ASSERTION'
        if r.get('assurance'):
            status='PASS_LOCAL_SCAN_ASSERTION' if all(scan.get(t,False) for t in r['assurance']) else 'HOLD_SECURITY_RECEIPT_REQUIRED'
        output.append(dict(id=r['id'],requirement=r['requirement'],status=status,assertions=matches,assurance=r.get('assurance',[]),open_reason=r['open_reason'],disposition=r.get('disposition'),scope=r.get('scope')))
    passed=sum(r['status']=='PASS_SYNTHETIC_ASSERTION' for r in output)
    scan_pass=sum(r['status']=='PASS_LOCAL_SCAN_ASSERTION' for r in output)
    # Extra named regressions are required even if their broader inventory
    # rows remain open. Require uncached package receipts and exact parent tests.
    extra=[
        ('unit-json','TestR14EvidenceCloseFailClosed'),
        ('unit-json','TestR14KernelBoundary'),
        ('postgres-json','TestPostgresR14ExportRollback'),
        ('postgres-race-json','TestPostgresR14ExportRollback'),
        ('postgres-json','TestPostgresR14InputIsolation'),
        ('postgres-race-json','TestPostgresR14InputIsolation'),
    ]
    extras=all(receipts.get(r) and receipts[r][2] and receipts[r][1].get(t)==['run','pass'] for r,t in extra)
    mapped=sum(bool(r['assertions']) and not r['open_reason'] and not r.get('assurance') for r in rows)
    if mapped!=60:raise ValueError("unexpected scope change")
    scoped=(passed==mapped and scan_pass==3 and scan.get('gitleaks') and extras)
    report=dict(schema='r14-acceptance-receipt/v1', synthetic_assertions_passed=passed,
                mapped_synthetic_target=mapped,local_scan_assertions_passed=scan_pass,
                mandatory_total=76,unresolved_total=76-passed-scan_pass,
                extra_regressions_passed=extras,gitleaks_passed=bool(scan.get('gitleaks')),
                mapped_evidence_gate='PASS' if scoped else 'HOLD',
                release='HOLD',cases=output)
    (evidence/'acceptance.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'R14_MANDATORY_ASSERTIONS={passed}/76')
    print(f'R14_LOCAL_SCAN_ASSERTIONS={scan_pass}/3')
    print(f'R14_UNRESOLVED={76-passed-scan_pass}')
    print('R14_MAPPED_EVIDENCE_GATE='+report['mapped_evidence_gate'])
    print('R14_ACCEPTANCE_GATE=HOLD')
    return bool(scoped)

def main():
    p=argparse.ArgumentParser();p.add_argument('--repo',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--require-complete',action='store_true');p.add_argument('--require-mapped',action='store_true');p.add_argument('--security',type=Path);a=p.parse_args()
    try: complete=evaluate(a.repo,a.evidence,a.security)
    except (ValueError,KeyError,OSError) as e:print('HOLD_ACCEPTANCE_RECEIPTS: '+str(e),file=sys.stderr);return 2
    return 2 if a.require_complete or (a.require_mapped and not complete) else 0
if __name__=='__main__':sys.exit(main())
