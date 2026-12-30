"""Assemble the signed v2.3.5 bytes without rebuilding the candidate binaries."""

import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

PIN = '69d2e8fb6e9714380f07aea175d26b9c840e4ea1'
BASE_PIN = '1092695e7c0284419405a68bb1714d9b89c8d98c'
MANIFEST_SHA = '91670b2995c4df86f29792bd7f4b44133cf33e1d12069bfae00251d9782b7048'
SIGNATURE_SHA = 'c0b3f078ddb60761b522b6847c9d44056aede6117fd61392768358cbdbe67392'
BASE_MANIFEST_SHA = 'd00e62b013bab1380b41f85dfafaba2d33a901608fc5a8226e186f24c3b67600'


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main(source, base, binaries, output):
    wire = Path(__file__).resolve().parent / 'wire'
    os.chdir(source)
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == PIN
    assert sha256(wire / 'RELEASE-MANIFEST.json') == MANIFEST_SHA
    assert sha256(wire / 'RELEASE-MANIFEST.sig') == SIGNATURE_SHA
    assert sha256(base / 'RELEASE-MANIFEST.json') == BASE_MANIFEST_SHA
    roots = json.loads(Path('internal/releaseauth/production-keys.json').read_bytes())
    assembly = runpy.run_path('scripts/assemble-patch-assets.py')
    verify = assembly['load_script']('verify-release.py').verify
    prior = verify(base, 'v2.3.4', BASE_PIN, roots)
    manifest = json.loads((wire / 'RELEASE-MANIFEST.json').read_bytes())
    prior_hashes = {item['name']: item['sha256'] for item in prior['assets']}

    output.mkdir()
    for entry in manifest['assets']:
        name = entry['name']
        path = output / name
        if name in ('rovunet-linux-amd64', 'rovunet-linux-arm64'):
            shutil.copyfile(binaries / name, path)
        elif prior_hashes.get(name) == entry['sha256']:
            shutil.copyfile(base / name, path)
        elif name == 'rovunet-panel-source.tar.gz':
            archive = assembly['source_archive'](assembly['git_tree']())
            assert archive[:9] == bytes.fromhex('1f8b08000000000002')
            path.write_bytes(archive[:9] + bytes([3]) + archive[10:])
        else:
            assert name in ('SHA256SUMS', 'TEST-SCOPE.txt'), name
            shutil.copyfile(wire / name, path)
        assert path.stat().st_size == entry['size'] and sha256(path) == entry['sha256'], name

    for name in ('RELEASE-MANIFEST.json', 'RELEASE-MANIFEST.sig'):
        shutil.copyfile(wire / name, output / name)
    assert len(verify(output, 'v2.3.5', PIN, roots)['assets']) == 38
    subprocess.run(['sha256sum', '-c', '--quiet', 'SHA256SUMS'], cwd=output, check=True)
    print('Authenticated 38 payloads, the production signature and both exact CI executables.')


if __name__ == '__main__':
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
