#!/usr/bin/env python3
"""Pinned R1.4 developer security checks; no release waiver or provenance claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

PINS={"staticcheck":("honnef.co/go/tools","v0.7.0"),"govulncheck":("golang.org/x/vuln","v1.7.0"),"gosec":("github.com/securego/gosec/v2","v2.28.0")}

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser();p.add_argument('--repo',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();repo=a.repo.resolve();out=a.output.resolve()
    if out.is_relative_to(repo) or out.exists():p.error('new evidence directory outside candidate required')
    out.mkdir(parents=True,mode=0o700);env=dict(os.environ,GOTOOLCHAIN='local',GOENV='off',GOWORK='off',GOFLAGS='-mod=readonly');env.pop('FINSERV_R11_TEST_DSN',None);env.pop('GOROOT',None);env.update(GOPROXY='https://proxy.golang.org',GOSUMDB='sum.golang.org',GOPRIVATE='',GONOSUMDB='',GONOPROXY='',GOINSECURE='')
    def git(*args):return subprocess.check_output(['git',*args],cwd=repo,text=True).strip()
    if git('diff','--name-only') or git('ls-files','--others','--exclude-standard'):p.error('candidate has unstaged/untracked files')
    tree=git('write-tree');results={'schema':'r14-security/v1','candidate_tree':tree,'go_mod_sha256':hashlib.sha256((repo/'go.mod').read_bytes()).hexdigest(),'go_sum_sha256':hashlib.sha256((repo/'go.sum').read_bytes()).hexdigest()};
    if results['go_mod_sha256']!='1a4ed29c35fbeda549d96bc4fd46af78186ed63ad004a5ce62bfed6fc873bf26' or results['go_sum_sha256']!='141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e':p.error('dependency lock mismatch')
    def run(name,cmd):
        try:
            v=subprocess.run(cmd,cwd=repo,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=600)
            (out/(name+'.log')).write_bytes(v.stdout);(out/(name+'.stderr')).write_bytes(v.stderr)
            return v.returncode,v.stdout
        except (OSError,subprocess.TimeoutExpired):return 99,b''
    rc,v=run('go-version',['go','version']);exact=rc==0 and len(v.split())>=3 and v.split()[2]==b'go1.26.12'
    if not exact:results['toolchain']='HOLD'
    else:results['toolchain']='PASS_GO_1_26_12'
    for tool,(module,version) in PINS.items():
        path=shutil.which(tool)
        if not exact or not path:results[tool]='HOLD_TOOL_MISSING';continue
        rc,v=run(tool+'-version',['go','version','-m',path]);binding=any(row.split()[:3]==[b'mod',module.encode(),version.encode()] for row in v.splitlines())
        if rc or not binding or not v.splitlines() or not v.splitlines()[0].endswith(b'go1.26.12'):results[tool]='HOLD_TOOL_IDENTITY';continue
        cmd={'staticcheck':[tool,'./...'],'govulncheck':[tool,'-json','./...'],'gosec':[tool,'-fmt=json','./...']}[tool]
        rc,v=run(tool,cmd);clean=False
        if rc==0:
            if tool=='staticcheck':clean=not v.strip() and not (out/(tool+'.stderr')).read_bytes().strip()
            elif tool=='gosec':
                try:
                    obj=json.loads(v);clean=obj.get('Issues')==[] and not obj.get('Golang errors') and obj.get('Stats',{}).get('files',0)>0
                except ValueError:pass
            else:
                # govulncheck emits a stream of JSON objects, not a single array.
                try:
                    dec=json.JSONDecoder();s=v.decode().strip();seen_config=False;finding=False
                    while s:
                        x,n=dec.raw_decode(s);s=s[n:].lstrip()
                        if not isinstance(x,dict):raise ValueError('non-object scanner event')
                        seen_config |= 'config' in x;finding |= 'finding' in x
                    clean=seen_config and not finding
                except (ValueError,UnicodeError):pass
        results[tool]='PASS_LOCAL_SCAN' if clean else 'HOLD_FINDINGS_OR_SCAN_ERROR'
        results[tool+'_exit_code']=rc
    for tool,version in [('gitleaks','8.30.1'),('syft','1.51.0')]:
        if not shutil.which(tool):results[tool]='HOLD_TOOL_MISSING';continue
        rc,v=run(tool+'-version',[tool,'version']);
        if rc or version.encode() not in v.replace(b"v"+version.encode(),version.encode()).split():results[tool]='HOLD_TOOL_IDENTITY';continue
        if tool=='gitleaks':
            rc,_=run(tool,[tool,'dir','--no-banner','--redact','--report-format','json','--report-path',str(out/'gitleaks.json'),'.'])
            try:clean=rc==0 and json.loads((out/'gitleaks.json').read_text())==[]
            except (OSError,ValueError):clean=False
            results[tool]='PASS_LOCAL_SCAN' if clean else 'HOLD_FINDINGS_OR_SCAN_ERROR'
        else:
            rc,v=run(tool,[tool,'dir:.','-o','spdx-json'])
            try:
                doc=json.loads(v);valid=rc==0 and doc.get('spdxVersion')=='SPDX-2.3' and bool(doc.get('packages'))
            except ValueError:valid=False
            if valid:(out/'sbom.spdx.json').write_bytes(v);results['sbom_sha256']=hashlib.sha256(v).hexdigest()
            results[tool]='PASS_LOCAL_SBOM' if valid else 'HOLD_SBOM'
    if tree!=git('write-tree') or git('diff','--name-only') or git('ls-files','--others','--exclude-standard'):results['source_binding']='HOLD_SOURCE_CHANGED'
    else:results['source_binding']='PASS'
    results['artifacts']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()}
    results['release']='HOLD_HOSTED_CI_REVIEW_ACCEPTANCE_PROVENANCE' 
    (out/'security.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results,indent=2));return 2 if any(str(v).startswith('HOLD') for k,v in results.items() if k!='release') else 0
if __name__=='__main__':sys.exit(main())
