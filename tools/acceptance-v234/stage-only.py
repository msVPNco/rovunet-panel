"""Upload the authenticated inventory to one existing private draft. Never publish."""
import hashlib, json, os, subprocess, sys
from pathlib import Path
candidate=Path(sys.argv[1]).resolve()
repo='msVPNco/rovunet-panel'
tag='v2.3.4'
pin='1092695e7c0284419405a68bb1714d9b89c8d98c'
rid=502626971
assert os.environ['GITHUB_REPOSITORY']==repo and os.environ['GITHUB_REF']=='refs/heads/release-acceptance/v2.3.4'
def api(s):return json.loads(subprocess.check_output(['gh','api','repos/'+repo+'/'+s]))
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
subprocess.run(['python3','-B','scripts/verify-release.py','--assets',candidate,'--tag',tag,'--commit',pin],check=True)
assert digest(candidate/'RELEASE-MANIFEST.json')=='d00e62b013bab1380b41f85dfafaba2d33a901608fc5a8226e186f24c3b67600'
assert digest(candidate/'RELEASE-MANIFEST.sig')=='d021eafc95a712747e9fbce2821ad5f37dd3d613deccf53dde8c5a1f32b89488'
expected={f.name:(f.stat().st_size,'sha256:'+digest(f)) for f in candidate.iterdir()}
assert len(expected)==40 and api('releases/latest')['tag_name']=='v2.3.3'
assert not api('git/matching-refs/tags/'+tag)
def check():
    d=api(f'releases/{rid}')
    assert d['draft'] and not d['prerelease'] and d['tag_name']==tag and d['target_commitish']==pin
    actual={a['name']:(a['size'],a['digest']) for a in d['assets'] if a['state']=='uploaded'}
    assert len(actual)==len(d['assets']) and actual.items()<=expected.items()
    print('Verified',len(actual),'of 40 in draft',rid,flush=True)
    return set(expected)-set(actual)
missing=check()
for group in [sorted(missing,key=lambda name:expected[name][0])]:
    for k in range(0,len(group),6):
        files=group[k:k+6]
        assert set(files)<=missing
        subprocess.run(['gh','release','upload',tag,'--repo',repo,*[candidate/name for name in files]],check=True)
        missing=check()
assert not missing and api('releases/latest')['tag_name']=='v2.3.3'
