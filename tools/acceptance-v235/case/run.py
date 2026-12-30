"""Run only inside disposable namespaces. Exercise the pinned release via isolated TLS and the official production trust root."""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import time

root=Path(__file__).parent
spec=importlib.util.spec_from_file_location('fixture',root/'test-signed-v232-update.py')
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

phase=sys.argv[1]
candidate=Path('/candidate')/m.PANELS[0]
baseline=Path('/baseline')
current,prior=m.checked_pair(Path('/candidate'),baseline)
work=Path('/var/tmp/rovunet-cli-test')
work.mkdir(mode=0o700)
calls=m.Calls(work,phase)
cert,key,state=m.namespace_environment(work,calls)
# Adapt the lab's systemctl fixture to instantiate the actual shipped template.
ctl=work/'tools/systemctl'
base=ctl.with_name('systemctl-base')
ctl.rename(base)
ctl.write_text("""#!/bin/bash
case "$1" in
list-units|list-unit-files) exit 0 ;;
esac
case "${!#}" in
rovunet-openvpn-internet@*.service)
    if [[ "$1" == restart ]]; then
        /review/systemctl-fixture.py stop "${!#}" && exec /review/systemctl-fixture.py start "${!#}"
        exit 1
    fi
    exec /review/systemctl-fixture.py "$@" ;;
esac
exec "$(dirname "$0")/systemctl-base" "$@"
""")
ctl.chmod(0o755)
for idx,a in enumerate((('link','add','wan234','type','veth','peer','name','wan234peer'),
          ('addr','add','11.17.34.10/24','dev','wan234'),
          ('link','set','wan234','up'),
          ('link','set','wan234peer','up'),
          ('route','add','default','dev','wan234'))):
    calls.run(f'net-{idx}','ip',*a)
runtime_dir=work/'runtime'
runtime_dir.mkdir()
for name in m.PINNED_RUNTIME_FILES:
    shutil.copyfile(baseline/name,runtime_dir/name)
for name in ('RELEASE-MANIFEST.json','RELEASE-MANIFEST.sig'):
    shutil.copyfile(Path('/runtime')/name,runtime_dir/name)
runtime=m.authenticate(runtime_dir,m.RUNTIME_TAG,m.PINNED_RUNTIME_FILES)
release=m.Releases(current,prior,runtime,calls,cert,key)
unit='rovunet-openvpn-internet@wan234.service'
expected=m.INSTALLED
leaf='managed-openvpn-tcp'
def feed(user,suffix):
    path=m.SUBDIR/(user['sub_token']+suffix)
    return {i['id']:i['link'] for i in m.decode(path.read_bytes())['items']}
def openvpn(user):
    for suffix in ('.json','.windows.json'):
        links=feed(user,suffix)
        assert leaf in links and links[leaf].startswith('ovpn://')
    return feed(user,'.json')[leaf]
def print_proof():
    calls.run('enablement','systemctl','is-enabled',unit)
    calls.run('status',expected,'openvpn','status')
    print(phase,'PASS, actual panel entry, two private feeds, durable service enablement',flush=True)
try:
    if phase=='fresh':
        result=m.fresh_phase(work,calls,release)
        user=m.decode(m.CONFIG.read_bytes())['users'][0]
        openvpn(user)
    elif phase in ('upgrade','adopt'):
        original=m.initialize_upgrade_fixture
        baseline_credential={}
        if phase=='adopt':
            def initialized(work,calls,release):
                files,before,trust,hashes=original(work,calls,release)
                calls.run('baseline-forwarding','sysctl','-w','net.ipv4.ip_forward=1')
                calls.run('baseline-preview-init',expected,'openvpn','init','--host','11.17.34.10','--port','1194')
                unit_template=Path('/etc/systemd/system/rovunet-openvpn-internet@.service')
                unit_template.write_bytes(calls.run('baseline-unit-template',expected,'openvpn','internet-unit'))
                unit_template.chmod(0o644)
                calls.run('baseline-start-openvpn','systemctl','start',unit)
                calls.run('baseline-enroll',expected,'users','--action','openvpn-subscription','--username',m.USER)
                before=m.account_snapshot(calls,'before-adopt')
                baseline_credential['ca']=Path('/var/lib/rovunet-openvpn/ca.pem').read_bytes()
                baseline_credential['client']=openvpn(before['users'][0]).split('#')[0]
                return files,before,trust,hashes
            m.initialize_upgrade_fixture=initialized
        result=m.upgrade_phase(work,calls,release)
        users=m.decode(m.CONFIG.read_bytes())['users']
        current_client=openvpn(next(u for u in users if u['username']==m.USER))
        other_client=openvpn(next(u for u in users if u['username']=='fixturebob'))
        assert other_client.split('#')[0]!=current_client.split('#')[0]
        if phase=='adopt':
            assert current_client.split('#')[0] == baseline_credential['client']
            assert Path('/var/lib/rovunet-openvpn/ca.pem').read_bytes()==baseline_credential['ca']
        assert any(e['fault']=='signature' and e['path'].endswith('/RELEASE-MANIFEST.sig') for e in release.requests)
    else:
        raise ValueError('unsupported phase')
    print_proof()
    assert m.digest(expected)==current['entries'][m.PANELS[0]]['sha256']
    assert any(e['fault'] is None and e['path'].endswith('/'+m.PANELS[0]) for e in release.requests)
    print(m.canonical(dict(phase=phase,arch=m.ARCH,release=m.TAG,baseline=m.BASE_TAG,commit=current['manifest']['source_commit'],manifest=current['manifest_sha256'],sha256=m.digest(expected),cases=list(result),operations=len(calls.items),trace_sha256=hashlib.sha256(m.canonical(calls.items)).hexdigest())).decode(),flush=True)
except Exception:
    for log in sorted((work/'logs').glob('*.log'),key=lambda p:p.stat().st_mtime)[-3:]:
        data=log.read_text(errors='replace')
        # Print the failed status without dumping subscription URLs or profiles.
        print(log.name, *(line for line in data.splitlines()
             if line.startswith(('Error:', 'Post-update pending:', '[!]','[✗]','[x]','[-]','OpenVPN setup pending'))),sep='\n',flush=True)
    raise
finally:
    x=work/'tools/systemctl'
    if x.exists(): os.system(str(x)+' stop '+unit)
