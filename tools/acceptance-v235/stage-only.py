"""Upload the authenticated inventory to one existing private draft. Never publish."""
import hashlib, json, os, subprocess, sys
from pathlib import Path
candidate=Path(sys.argv[1]).resolve()
repo='msVPNco/rovunet-panel'
tag='v2.3.5'
pin='69d2e8fb6e9714380f07aea175d26b9c840e4ea1'
rid=503669894
assert os.environ['GITHUB_REPOSITORY']==repo and os.environ['GITHUB_REF']=='refs/heads/release-acceptance/v2.3.5'
def api(s):return json.loads(subprocess.check_output(['gh','api','repos/'+repo+'/'+s]))
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
subprocess.run(['python3','-B','scripts/verify-release.py','--assets',candidate,'--tag',tag,'--commit',pin],check=True)
assert digest(candidate/'RELEASE-MANIFEST.json')=='91670b2995c4df86f29792bd7f4b44133cf33e1d12069bfae00251d9782b7048'
assert digest(candidate/'RELEASE-MANIFEST.sig')=='c0b3f078ddb60761b522b6847c9d44056aede6117fd61392768358cbdbe67392'
expected={f.name:(f.stat().st_size,'sha256:'+digest(f)) for f in candidate.iterdir()}
assert len(expected)==40 and api('releases/latest')['tag_name']=='v2.3.4'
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
assert not missing and api('releases/latest')['tag_name']=='v2.3.4'
