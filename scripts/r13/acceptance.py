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

def evaluate(repo: Path, evidence: Path, security: Path | None = None):
    rows = json.loads((repo/'scripts/r13/acceptance-map.json').read_text())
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
        if sr.get('candidate_tree')!=tree or sr.get('source_binding')!='PASS':raise ValueError('security receipt source mismatch')
        if sr.get('go_sum_sha256')!='092c58bca6fe11238869064604a2e88ae692493c62ad3ef5b1f35261d79951e2':raise ValueError('security receipt dependency mismatch')
        for name,h in sr.get('artifacts',{}).items():
            if Path(name).name!=name or not (security/name).is_file() or hashlib.sha256((security/name).read_bytes()).hexdigest()!=h:raise ValueError('security artifact hash mismatch')
        for tool in ('govulncheck','gosec','staticcheck'):
            if sr.get(tool)=='PASS_LOCAL_SCAN' and tool+'-version.log' in sr.get('artifacts',{}) and tool+'.log' in sr.get('artifacts',{}):scan[tool]=True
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
        output.append(dict(id=r['id'],requirement=r['requirement'],status=status,assertions=matches,assurance=r.get('assurance',[]),open_reason=r['open_reason']))
    passed=sum(r['status']=='PASS_SYNTHETIC_ASSERTION' for r in output)
    scan_pass=sum(r['status']=='PASS_LOCAL_SCAN_ASSERTION' for r in output)
    report=dict(schema='r13-acceptance-receipt/v1',synthetic_assertions_passed=passed,local_scan_assertions_passed=scan_pass,mandatory_total=76,release='HOLD' if passed+scan_pass!=76 else 'REVIEW_REQUIRED',cases=output)
    (evidence/'acceptance.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'R13_MANDATORY_ASSERTIONS={passed}/76')
    print(f'R13_LOCAL_SCAN_ASSERTIONS={scan_pass}/3')
    print('R13_ACCEPTANCE_GATE='+report['release'])
    return passed+scan_pass==76

def main():
    p=argparse.ArgumentParser();p.add_argument('--repo',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--require-complete',action='store_true');p.add_argument('--security',type=Path);a=p.parse_args()
    try: complete=evaluate(a.repo,a.evidence,a.security)
    except (ValueError,KeyError,OSError) as e:print('HOLD_ACCEPTANCE_RECEIPTS: '+str(e),file=sys.stderr);return 2
    return 2 if a.require_complete and not complete else 0
if __name__=='__main__':sys.exit(main())
