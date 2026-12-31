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

def evaluate(repo: Path, evidence: Path):
    rows = json.loads((repo/'scripts/r12/acceptance-map.json').read_text())
    expected = {}
    for p in sorted((repo/'test/contracts').glob('*.yaml')):
        for item in yaml.safe_load(p.read_text())['cases']:
            if item['id'] in expected: raise ValueError('duplicate contract ID')
            expected[item['id']] = item['requirement']
    if len(expected)!=76 or len(rows)!=76 or {r['id']:r['requirement'] for r in rows}!=expected:
        raise ValueError('mandatory inventory mismatch')
    receipts={}
    for name in ('unit-json','postgres-json','postgres-race-json'):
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
    output=[]
    for r in rows:
        assertions=r['assertions']; status='OPEN' if not assertions else 'HOLD_NOT_PROVEN';matches=[]
        for a in assertions:
            rec=receipts.get(a['receipt']); states=rec[1].get(a['test'],[]) if rec else []
            ok=bool(rec and rec[2] and states==['run','pass'])
            matches.append(dict(**a,passed=ok,receipt_sha256=rec[0] if rec else None))
        if assertions and all(a['passed'] for a in matches) and not r['open_reason']:status='PASS_SYNTHETIC_ASSERTION'
        output.append(dict(id=r['id'],requirement=r['requirement'],status=status,assertions=matches,open_reason=r['open_reason']))
    passed=sum(r['status']=='PASS_SYNTHETIC_ASSERTION' for r in output)
    report=dict(schema='r12-acceptance-receipt/v1',synthetic_assertions_passed=passed,mandatory_total=76,release='HOLD' if passed!=76 else 'REVIEW_REQUIRED',cases=output)
    (evidence/'acceptance.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'R12_MANDATORY_ASSERTIONS={passed}/76')
    print('R12_ACCEPTANCE_GATE='+report['release'])
    return passed==76

def main():
    p=argparse.ArgumentParser();p.add_argument('--repo',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--require-complete',action='store_true');a=p.parse_args()
    try: complete=evaluate(a.repo,a.evidence)
    except (ValueError,KeyError,OSError) as e:print('HOLD_ACCEPTANCE_RECEIPTS: '+str(e),file=sys.stderr);return 2
    return 2 if a.require_complete and not complete else 0
if __name__=='__main__':sys.exit(main())
