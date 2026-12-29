"""Reproduce the exact signed v2.3.4 package from the checked-out tree and signed v2.3.3."""
from pathlib import Path
import hashlib, json, os, runpy, shutil, subprocess, sys
source, base, out = map(lambda x: Path(x).resolve(),sys.argv[1:])
wire=Path(__file__).resolve().parent/'wire'
pin='1092695e7c0284419405a68bb1714d9b89c8d98c'
old='4b4f06b1f6aa437e94336c09defb0b56551d75f8'
def digest(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
os.chdir(source)
assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==pin
assert digest(wire/'RELEASE-MANIFEST.json')=='d00e62b013bab1380b41f85dfafaba2d33a901608fc5a8226e186f24c3b67600'
assert digest(wire/'RELEASE-MANIFEST.sig')=='d021eafc95a712747e9fbce2821ad5f37dd3d613deccf53dde8c5a1f32b89488'
assert digest(base/'RELEASE-MANIFEST.json')=='1d2ad14bc3cea636435a0378db1f82ee82ac7800316e39e1a748e3e9324fb705'
asm=runpy.run_path('scripts/assemble-patch-assets.py')
ver=asm['load_script']('verify-release.py')
roots=json.loads(Path('internal/releaseauth/production-keys.json').read_bytes())
prior=ver.verify(base,'v2.3.3',old,roots)
assert {f.name for f in out.iterdir()}=={'rovunet-linux-amd64','rovunet-linux-arm64'}
for entry in prior['assets']:
    n=entry['name']
    if n not in asm['REPLACED']: shutil.copyfile(base/n,out/n)
for n in ('TEST-SCOPE.txt','SHA256SUMS','RELEASE-MANIFEST.json','RELEASE-MANIFEST.sig'):
    shutil.copyfile(wire/n,out/n)
shutil.copyfile('install.sh',out/'install.sh')
archive=asm['source_archive'](asm['git_tree']())
assert archive[:9]==bytes.fromhex('1f8b08000000000002')
# Normalize the gzip OS indicator to Unix for Python versions that emit 255.
(out/'rovunet-panel-source.tar.gz').write_bytes(archive[:9]+bytes([3])+archive[10:])
for item in json.loads((out/'RELEASE-MANIFEST.json').read_bytes())['assets']:
    assert digest(out/item['name'])==item['sha256'],item['name']
verified=ver.verify(out,'v2.3.4',pin,roots)
assert len(verified['assets'])==38
subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=out,check=True)
print('Both manifests and all payloads verified against the production root.')
