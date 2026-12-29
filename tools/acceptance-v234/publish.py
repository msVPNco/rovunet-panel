"""Promote just the authenticated v2.3.4 draft. There is no signing or upload here."""
import hashlib, json, os, subprocess, sys
from pathlib import Path
assert sys.flags.optimize == 0
repo='msVPNco/rovunet-panel'
tag='v2.3.4'
pin='1092695e7c0284419405a68bb1714d9b89c8d98c'
rid=502626971
here=Path(__file__).resolve().parent
wire=here/'wire'
def api(s,*args,body=None):
    return json.loads(subprocess.check_output(['gh','api','repos/'+repo+'/'+s,*args],input=body))
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
assert digest(here/'notes.md')=='7d2cb87a85592f0f76331d752634a8471e00b59add6cbb0fc483f557616dfe62'
assert digest(here/'validated.json')=='cfd30f8b70d452bf1f61843ab1813c1e3840886d9c57c5134db99a6d36a6d637'
receipt=json.loads((here/'validated.json').read_bytes())
assert receipt['source_commit']==pin and receipt['tag']==tag and receipt['release_id']==rid
assert len(receipt['checks'])==6 and {(r['arch'],r['phase']) for r in receipt['checks']}=={(a,p) for a in ('amd64','arm64') for p in ('fresh','upgrade','adopt')}
manifest=wire/'RELEASE-MANIFEST.json'
signature=wire/'RELEASE-MANIFEST.sig'
assert digest(manifest)==receipt['manifest_sha256'] and digest(signature)==receipt['signature_sha256']
expected={a['name']:(a['size'],'sha256:'+a['sha256']) for a in json.loads(manifest.read_bytes())['assets']}
for f in (manifest,signature):
    expected[f.name]=(f.stat().st_size,'sha256:'+digest(f))
assert len(expected)==40
def check(state,private):
    assert state['id']==rid and state['tag_name']==tag and state['target_commitish']==pin
    assert state['draft'] is private and not state['prerelease'] and len(state['assets'])==40
    assert all(a['state']=='uploaded' for a in state['assets'])
    assert {a['name']:(a['size'],a['digest']) for a in state['assets']}==expected
    print('Release identity and all 40 file digests match. Draft:',private,flush=True)
run=api('actions/runs/52557778291')
assert run['head_sha']=='c41d533402418e934d553029ea8b923239fa5d6f' and run['conclusion']=='success'
assert api('releases/latest')['tag_name']=='v2.3.3'
assert api('git/ref/tags/v2.3.3')['object']['sha']=='4b4f06b1f6aa437e94336c09defb0b56551d75f8'
assert not api('git/matching-refs/tags/'+tag)
assert api('commits/feature/v2.3.4-openvpn-setup')['sha']==pin
check(api(f'releases/{rid}'),True)
if sys.argv[1:]==['--check']: sys.exit(0)
assert sys.argv[1:]==['--publish-v2.3.4'] and os.environ['GITHUB_REPOSITORY']==repo
assert os.environ['GITHUB_REF']=='refs/heads/release-publication/v2.3.4' and os.environ['GITHUB_EVENT_NAME']=='push'
patch={'name':'Rovunet Panel v2.3.4 — Automatic OpenVPN setup','body':(here/'notes.md').read_text(encoding='utf-8'),
       'draft':False,'prerelease':False,'make_latest':'true'}
result=api(f'releases/{rid}','--method','PATCH','--input','-',body=json.dumps(patch).encode())
check(result,False)
print(result['html_url'])
