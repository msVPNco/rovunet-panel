"""Reproduce the reviewed unsigned files and stage only in the designated private draft."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

repo = 'msVPNco/rovunet-panel'
commit = 'ab285681d87fd4a9c536891324fc3f0d0a049937'
tag = 'v2.3.2'
draft = 502251295
here = Path(__file__).resolve().parent
assets = here / 'assets'
manifest = here / 'RELEASE-MANIFEST.json'
pin = 'e3b397a41b7cf6d560b5faff1fdb4d34c5c62ef9aef7daf703a1968dba47c327'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def gh(*args):
    return subprocess.check_output(['gh', *args])


def api(path):
    return json.loads(gh('api', 'repos/' + repo + '/' + path))


def missing(files):
    release = api(f'releases/{draft}')
    check(release['id'] == draft and release['draft'] is True and not release['prerelease']
          and release['target_commitish'] == commit and release['tag_name'] == tag,
          'Unexpected draft state')
    seen = set()
    for entry in release['assets']:
        name = entry['name']
        check(name in files and name not in seen and entry['state'] == 'uploaded'
              and (entry['size'], entry['digest']) == files[name], name)
        seen.add(name)
    return sorted(set(files) - seen)


def main():
    check(subprocess.check_output(['git', 'rev-parse', 'HEAD']).decode().strip() == commit, 'Wrong source')
    check(digest(manifest) == pin, 'Wrong manifest')
    prep = runpy.run_path('scripts/prepare-v2.2.4-release.py')
    doc = prep['manifest_identity'](manifest.read_bytes(), commit, tag)
    check(doc['key_id'] == prep['authority']()['keys'][0]['id'], 'Wrong key identity')
    files = {e['name']: (e['size'], 'sha256:' + e['sha256']) for e in doc['assets']}
    check(len(files) == 38, 'Wrong asset count')
    files[manifest.name] = (manifest.stat().st_size, 'sha256:' + pin)
    if sys.argv[1:] == ['assemble']:
        base = here / 'base'
        check(digest(base / manifest.name) == '7c79f28531bbdb3b001e017243bf2198d1a70e5c0b3ecdcd63a65c599b02c94b',
              'Wrong baseline manifest')
        verifier = runpy.run_path('scripts/verify-release.py')
        old = verifier['verify'](base, 'v2.3.1', '95a15607aa4a7cfdc8ddd267810518ae4cdebe76', prep['authority']())
        for entry in old['assets']:
            name = entry['name']
            if name not in prep['REPLACED']:
                shutil.copyfile(base / name, assets / name)
        shutil.copyfile('install.sh', assets / 'install.sh')
        for name in ('TEST-SCOPE.txt', 'SHA256SUMS', manifest.name):
            shutil.copyfile(here / name, assets / name)
        assembler = runpy.run_path('scripts/assemble-patch-assets.py')
        (assets / 'rovunet-panel-source.tar.gz').write_bytes(assembler['source_archive'](assembler['git_tree']()))
        subprocess.run(['sha256sum', '--check', 'SHA256SUMS'], cwd=assets, check=True)
    check({p.name for p in assets.iterdir()} == set(files), 'Unexpected files')
    for name, info in files.items():
        path = assets / name
        check(not path.is_symlink() and (path.stat().st_size, 'sha256:' + digest(path)) == info, name)
    print('All 39 local files match the pinned candidate.', flush=True)
    if sys.argv[1:] == ['assemble']:
        return
    check(sys.argv[1:] == ['upload'], 'Unknown operation')
    latest = api('releases/latest')
    check(latest['id'] == 497325707 and latest['tag_name'] == 'v2.3.1', 'Baseline changed')
    check(not api('git/matching-refs/tags/' + tag), 'Tag already exists')
    waiting = missing(files)
    for i in range(0, len(waiting), 5):
        group = waiting[i:i+5]
        check(set(group) <= set(missing(files)), 'Concurrent update')
        gh('release', 'upload', tag, '--repo', repo, *[str(assets / n) for n in group])
        print('Verified draft assets:', len(files) - len(missing(files)), flush=True)
    check(not missing(files), 'Draft incomplete')


if __name__ == '__main__':
    main()
