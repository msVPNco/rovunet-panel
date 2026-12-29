#!/usr/bin/env python3
"""Actual CLI/engines in private mount+network namespaces; systemd is simulated.

Only synthetic accounts/certificates are used. No host services, routes or
firewall rules are changed. Run as root on a disposable Linux build host.
"""
import argparse, hashlib, json, os, pathlib, shlex, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time

SYSTEMCTL = r'''#!/usr/bin/python3
import json,os,pathlib,shlex,signal,subprocess,sys,time
root=pathlib.Path(os.environ['COMPLETE_TEST_STATE'])
args=sys.argv[1:]
action=args[0]
units=[x for x in args[1:] if not x.startswith('-')]
name=units[0] if units else ''
if name and not name.endswith(('.timer','.service')):name+='.service'
with (root/'calls').open('a') as f:f.write(action+' '+name+'\n')
pidfile=root/(name+'.pid')
def active():
    if name.endswith('.timer'):return True
    if not pidfile.exists():return False
    try:
        pid=int(pidfile.read_text())
        os.kill(pid,0)
        return pathlib.Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[0]!='Z'
    except (ProcessLookupError,FileNotFoundError):return False
if action in ('list-unit-files','list-units') and any('rovunet-openvpn-' in arg for arg in units):
    # The private mount has no unrelated OpenVPN units.
    if (pathlib.Path('/run/rovunet-systemd-fixture')/'rovunet-openvpn-internet@complete0.service').exists():
        print('rovunet-openvpn-internet@complete0.service '+('enabled' if action=='list-unit-files' else 'loaded active running'))
    sys.exit(0)
if args[-1]=='rovunet-openvpn-internet@complete0.service':
    os.execv(os.environ['OVPN_SYSTEMCTL_FIXTURE'],[os.environ['OVPN_SYSTEMCTL_FIXTURE'],*args])
if action=='is-active':print('active' if active() else 'inactive');sys.exit(0 if active() else 3)
if action=='is-enabled':print('enabled');sys.exit(0)
if action=='show':
    value='active' if active() else 'inactive'
    if '--value' in args:print(value)
    else:print('Id='+name+'\nActiveState='+value+'\nUnitFileState=enabled\nMainPID='+(pidfile.read_text() if pidfile.exists() else '0'))
    sys.exit(0)
if action in ('daemon-reload','enable','disable','reset-failed'):sys.exit(0)
if action=='restart':
    subprocess.run([sys.argv[0],'stop',name],check=True)
    subprocess.run([sys.argv[0],'start',name],check=True)
    sys.exit(0)
if action=='start':
    if name.endswith('.timer') or active():sys.exit(0)
    unit=pathlib.Path('/etc/systemd/system')/name
    settings={};environment=dict(os.environ)
    for line in unit.read_text().splitlines():
        k,sep,v=line.partition('=')
        if sep:
            settings[k]=v
            if k=='Environment':
                for entry in shlex.split(v):
                    key,_,value=entry.partition('=');environment[key]=value
    if settings.get('ExecCondition'):subprocess.run(shlex.split(settings['ExecCondition']),check=True)
    log=(root/(name+'.log')).open('ab')
    command=shlex.split(settings['ExecStart'])
    if settings.get('StateDirectory'):
        directory=pathlib.Path('/var/lib')/settings['StateDirectory'];directory.mkdir(mode=0o700,exist_ok=True)
        pathlib.Path('/var/lib/mita').mkdir(exist_ok=True)
        command=['unshare','--mount','sh','-c','mount --make-rprivate /; mount --bind "$1" /var/lib/mita; shift; exec "$@"','mita-test',str(directory)]+command
    child=subprocess.Popen(command,env=environment,stdout=log,stderr=log,start_new_session=True)
    pidfile.write_text(str(child.pid));log.close()
    if settings.get('ExecStartPost'):subprocess.run(shlex.split(settings['ExecStartPost']),check=True)
    sys.exit(0)
if action=='stop':
    if pidfile.exists():
        try:os.kill(int(pidfile.read_text()),signal.SIGTERM)
        except ProcessLookupError:pass
        deadline=time.monotonic()+5
        while active() and time.monotonic()<deadline:time.sleep(.02)
        if active():raise SystemExit('Fixture service did not stop: '+name)
        pidfile.unlink(missing_ok=True)
    sys.exit(0)
raise SystemExit('Unexpected systemctl operation: '+action+' '+name)
'''

def run(*args,**kw):
    result=subprocess.run(list(args),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,**kw)
    if result.returncode:
        print(result.stdout.decode(errors='replace'),flush=True)
        raise subprocess.CalledProcessError(result.returncode,list(args),output=result.stdout)
    return result

def feeds():
    root=pathlib.Path('/var/lib/rovunet/subscriptions/sub')
    result={}
    for path in root.glob('*.json'):
        data=json.loads(path.read_text())
        if isinstance(data.get('items'),list) and not path.name.endswith('.trust.json'):result['windows' if path.name.endswith('.windows.json') else 'android']=(path.name,data)
    return result

def snapshot(root):
    return {str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}

def seed_existing_service(unit_dir,state,name):
    """Pair each synthetic old process with its installed unit, as in production."""
    unit='rovunet-core-'+name+'.service'
    path=unit_dir/unit
    path.write_text('[Unit]\nDescription=Synthetic existing core '+name+'\n'
                    '[Service]\nType=simple\nExecStart=/bin/sleep 240\n'
                    '[Install]\nWantedBy=multi-user.target\n')
    path.chmod(0o644)
    process=subprocess.Popen(['/bin/sleep','240'])
    (state/(unit+'.pid')).write_text(str(process.pid))
    return process

def replacement_evidence(old, old_files, saved_options):
    """Require completed retirement, unchanged private backup, and live new rules."""
    root=old.parent/'core-replacements'
    owners=json.loads((old.parent/'firewall-owners.json').read_text())
    evidence={}
    for previous,name,protocol,method in (
        ('wireguard','managed-ss2022-aes128','ss2022-aes128','2022-blake3-aes-128-gcm'),
        ('managed-tuic','managed-ss-aead-chacha20','ss-aead-chacha20','chacha20-ietf-poly1305'),
    ):
        port=saved_options[previous]['port']
        assert not (old/previous).exists(), 'Retired default remains: '+previous
        journal=root/(previous+'.json')
        record=json.loads(journal.read_text())
        assert record['version']==1 and record['stage']=='done' and record['was_active']
        assert record['old_name']==previous and record['new_name']==name
        assert record['new_protocol']==protocol and record['port']==port
        assert record['host']==saved_options[previous]['host']
        backup=pathlib.Path(record['backup'])
        assert backup.parent==root and backup.is_dir()
        assert journal.stat().st_mode&0o777==0o600 and backup.stat().st_mode&0o777==0o700
        expected={path[len(previous)+1:]:data for path,data in old_files.items() if path.startswith(previous+'/')}
        assert expected and snapshot(backup)==expected, 'Private backup changed original '+previous
        assert all(p.stat().st_mode&0o777==0o600 for p in backup.rglob('*') if p.is_file())
        options=json.loads((old/name/'options.json').read_text())
        assert options['protocol']==protocol and options['port']==port and options['dedicatedXray']
        assert options['host']==saved_options[previous]['host']
        server=json.loads((old/name/'server.json').read_text())
        inbounds=[inbound for inbound in server['inbounds'] if inbound['protocol']=='shadowsocks']
        assert len(inbounds)==1 and inbounds[0]['port']==port
        settings=inbounds[0]['settings']
        assert settings['network']=='tcp,udp' and len(settings['clients'])==1
        if protocol=='ss2022-aes128':assert settings['method']==method
        else:assert not settings.get('method') and settings['clients'][0]['method']==method
        unit=(pathlib.Path('/etc/systemd/system')/('rovunet-core-'+name+'.service')).read_text()
        assert 'ExecStart=/usr/local/bin/rovunet-xray-managed run -c '+str(old/name/'server.json') in unit
        for transport in ('tcp','udp'):
            entry=owners[str(port)+'/'+transport]
            assert entry['owners']=={'core:'+name:True}, 'Replacement lost exclusive firewall ownership'
            run('iptables','-C','INPUT','-p',transport,'--dport',str(port),'-j','ACCEPT')
        evidence[previous]={'replacement':name,'protocol':protocol,'method':method,'port':port,
                            'dedicated_runtime':True,'tcp_udp_firewall_ownership':'PASS','private_original_backup':'PASS'}
    return evidence

def child(a):
    for name in ('mnt','net','pid'):
        parent=os.environ.get('ROVUNET_COMPLETE_PARENT_'+name.upper())
        if not parent or parent==os.readlink('/proc/self/ns/'+name):
            raise RuntimeError('Private mount/network/PID namespaces are required')
    work=pathlib.Path(a.work)
    # Preserve resolved tools: binding /etc hides Debian alternatives symlinks.
    nettools={name:str(pathlib.Path(shutil.which(name)).resolve()) for name in ('iptables','iptables-save','iptables-restore') if shutil.which(name)}
    state=work/'systemd';state.mkdir()
    run('mount','--make-rprivate','/')
    for name,target in [('etc','/etc'),('varlib','/var/lib'),('bin','/usr/local/bin'),('root','/root')]:
        source=work/name;source.mkdir()
        run('mount','--bind',str(source),target)
    os.environ['COMPLETE_TEST_STATE']=str(state)
    os.environ['OVPN_SYSTEMCTL_FIXTURE']=str(pathlib.Path(__file__).resolve().parents[1]/'tools/openvpn/systemctl-fixture.py')
    run('mount','-t','tmpfs','tmpfs','/run')
    pathlib.Path('/run/lock').mkdir()
    fake=work/'fake-bin';fake.mkdir();(fake/'systemctl').write_text(SYSTEMCTL);(fake/'systemctl').chmod(0o755)
    for name,target in nettools.items():(fake/name).symlink_to(target)
    os.environ['PATH']=str(fake)+':'+os.environ['PATH']
    os.environ['SSL_CERT_FILE']=str(work/'ca.crt')
    os.environ['SSL_CERT_DIR']=str(work/'empty-ca-directory')
    pathlib.Path('/etc/systemd/system').mkdir(parents=True)
    pathlib.Path('/etc/rovunet').mkdir()
    shutil.copytree(work/'fixture/core','/etc/rovunet/core')
    shutil.copyfile(work/'fixture/config.json','/etc/rovunet/config.json')
    for source,target in [(a.panel,'rovunet'),(a.xray,'rovunet-xray-managed'),(a.engine,'rovunet-amneziawg-go'),(a.tool,'rovunet-awg'),(a.sing_box,'rovunet-sing-box'),(a.mita,'rovunet-mita')]:
        shutil.copyfile(source,'/usr/local/bin/'+target);os.chmod('/usr/local/bin/'+target,0o755)
    # A deliberately incompatible legacy runtime must remain untouched.
    legacy=b'#!/bin/sh\necho legacy-fixture-runtime\nexit 0\n'
    pathlib.Path('/usr/local/bin/xray').write_bytes(legacy);os.chmod('/usr/local/bin/xray',0o755)
    arch=os.uname().machine
    assert arch=='x86_64'
    records=[]
    for asset,path,commit in [('amneziawg-go','rovunet-amneziawg-go','b5928efb6ca19f0153958460c3d141f04abc5c2e'),('awg','rovunet-awg','ee0f0a9aa34ff0a0da4b3433b9512781cfe02843')]:
        records.append(dict(asset=asset+'-linux-amd64',commit=commit,sha256=hashlib.sha256(pathlib.Path('/usr/local/bin',path).read_bytes()).hexdigest()))
    pathlib.Path('/usr/local/bin/rovunet-awg-provenance.json').write_text(json.dumps({'engines':records}))
    certdir=pathlib.Path('/root/.local/share/caddy/certificates/fixture/n.example.com');certdir.mkdir(parents=True)
    shutil.copyfile(work/'leaf.crt',certdir/'n.example.com.crt');shutil.copyfile(work/'leaf.key',certdir/'n.example.com.key')
    run('ip','link','set','lo','up')
    # Real TLS 1.3 + h2 target inside this private namespace; no WAN exception.
    pathlib.Path('/etc/hosts').write_text('127.0.0.1 localhost www.cloudflare.com\n')
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(str(work/'leaf.crt'),str(work/'leaf.key'));tls.set_alpn_protocols(['h2'])
    target=socket.socket();target.bind(('127.0.0.1',443));target.listen()
    def target_loop():
        while True:
            try:
                conn,_=target.accept()
                try:
                    with tls.wrap_socket(conn,server_side=True):pass
                except (ssl.SSLError,OSError):conn.close()
            except OSError:return
    threading.Thread(target=target_loop,daemon=True).start()
    run('ip','link','add','complete0','type','veth','peer','name','complete-peer')
    run('ip','link','set','complete-peer','up')
    run('ip','addr','add','198.51.100.1/24','dev','complete0')
    run('ip','link','set','complete0','up')
    run('ip','route','add','default','dev','complete0')
    processes={}
    try:
        old=pathlib.Path('/etc/rovunet/core')
        old_names=sorted(p.name for p in old.iterdir() if p.is_dir())
        retired={'wireguard','managed-tuic'}
        assert retired.issubset(old_names)
        saved_options={name:json.loads((old/name/'options.json').read_text()) for name in old_names}
        # Existing installations own their listener rules before the migration.
        # Seed that state inside this private network namespace, then require
        # both TCP/UDP ownership and rules to survive removal of the old UDP core.
        old_owners={}
        for name in old_names:
            # service.Stop checks the installed unit before calling systemctl.
            # A PID without a unit is not a coherent existing-service fixture.
            processes[name]=seed_existing_service(pathlib.Path('/etc/systemd/system'),state,name)
            meta=dict(line.split('=',1) for line in (old/name/'meta').read_text().splitlines() if '=' in line)
            for transport in meta['proto'].split(','):
                port=meta['port'];key=port+'/'+transport
                assert key not in old_owners
                run('iptables','-A','INPUT','-p',transport,'--dport',port,'-j','ACCEPT')
                old_owners[key]={'owners':{'core:'+name:True},'preexisting':False}
        (old.parent/'firewall-owners.json').write_text(json.dumps(old_owners))
        run('/usr/local/bin/rovunet','subscriptions-refresh')
        before=feeds();assert len(before['android'][1]['items'])==19 and len(before['windows'][1]['items'])==19
        old_files=snapshot(old)
        config_before=pathlib.Path('/etc/rovunet/config.json').read_bytes()
        output=run('/usr/local/bin/rovunet','complete-setup').stdout.decode()
        (work/'first-setup.log').write_text(output)
        after=feeds()
        for platform in ('android','windows'):
            items=after[platform][1]['items']
            assert len([item for item in items if item['id']!='managed-openvpn-tcp'])==28
            assert len({item['id'] for item in items})==len(items)
            profiles=[item['link'] for item in items if item['id']=='managed-openvpn-tcp']
            assert len(profiles)==1 and profiles[0].startswith('ovpn://'), 'Expected one private OpenVPN route'
            assert len(items)==29
        run('systemctl','is-enabled','rovunet-openvpn-internet@complete0.service')
        assert b'10.77.0.1/24' in run('ip','-4','addr','show','dev','rvovpn0').stdout
        assert b'masquerade' in run('nft','list','table','inet','rovunet_ovpn').stdout
        for platform in before:
            assert before[platform][0]==after[platform][0]
            links={item['id']:item['link'] for item in after[platform][1]['items']}
            for item in before[platform][1]['items']:
                if item['id'] in retired:assert item['id'] not in links
                else:assert links[item['id']]==item['link'], 'Unrelated profile changed: '+item['id']
            for name in ('managed-ss2022-aes128','managed-ss-aead-chacha20'):assert links[name]
        assert config_before==pathlib.Path('/etc/rovunet/config.json').read_bytes()
        for path,data in old_files.items():
            if path.split('/',1)[0] not in retired:assert (old/path).read_bytes()==data
        evidence=replacement_evidence(old,old_files,saved_options)
        assert pathlib.Path('/usr/local/bin/xray').read_bytes()==legacy
        for name,p in processes.items():
            if name in retired:
                unit=pathlib.Path('/etc/systemd/system')/('rovunet-core-'+name+'.service')
                pidfile=state/(unit.name+'.pid')
                assert p.poll() is not None, ('Retired service still runs: '+name+
                    ' pid='+str(p.pid)+' unit_exists='+str(unit.exists())+' pidfile_exists='+str(pidfile.exists()))
                assert not unit.exists() and not pidfile.exists(), 'Retired service state remains: '+name
            else:assert p.poll() is None, 'Unrelated process was stopped: '+name
        owners=json.loads((old.parent/'firewall-owners.json').read_text())
        for key,entry in old_owners.items():
            if not any('core:'+name in entry['owners'] for name in retired):assert owners[key]==entry
        backups=list(pathlib.Path('/etc/rovunet/setup-backups').glob('*.backup'));assert len(backups)==1
        run('/usr/local/bin/rovunet','backup-check',str(backups[0]))
        new_files=snapshot(old)
        private_backups=snapshot(old.parent/'core-replacements')
        run('/usr/local/bin/rovunet','complete-setup')
        again=feeds()
        for platform in after:
            assert again[platform][0]==after[platform][0]
            assert again[platform][1]['items']==after[platform][1]['items'], 'Retry changed private route credentials'
        assert snapshot(old)==new_files
        assert snapshot(old.parent/'core-replacements')==private_backups
        assert replacement_evidence(old,old_files,saved_options)==evidence
        assert len(list(pathlib.Path('/etc/rovunet/setup-backups').glob('*.backup')))==1
        calls=(state/'calls').read_text().splitlines()
        for name in old_names:
            assert 'start rovunet-core-'+name+'.service' not in calls
            assert 'restart rovunet-core-'+name+'.service' not in calls
            if name in retired:
                stops=[i for i,line in enumerate(calls) if line=='stop rovunet-core-'+name+'.service']
                started=calls.index('start rovunet-core-'+evidence[name]['replacement']+'.service')
                assert len(stops)>=2 and min(stops)<started<max(stops)
            else:assert 'stop rovunet-core-'+name+'.service' not in calls
        print(json.dumps({'actual_panel_cli':True,'actual_xray_and_awg_processes':True,'systemd':'simulated','host_modified':False,
            'android_profiles':len(after['android'][1]['items']),'windows_profiles':len(after['windows'][1]['items']),
            'openvpn_tcp':'one per feed, enabled, TUN and NAT checked','subscription_urls_accounts':'preserved',
            'unrelated_profiles_credentials_core_files':'preserved','replacements':evidence,
            'incompatible_legacy_runtime_and_unrelated_processes':'preserved','private_backup_validation':'PASS','idempotent_retry':'PASS'},indent=2))
    finally:
        run('systemctl','stop','rovunet-openvpn-internet@complete0.service')
        pids=[p.pid for p in processes.values()]
        pids += [int(p.read_text()) for p in state.glob('*.pid')]
        for pid in set(pids):
            try:os.kill(pid,signal.SIGTERM)
            except ProcessLookupError:pass
        time.sleep(.5)
        for pid in set(pids):
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass

def main():
    p=argparse.ArgumentParser()
    for name in ('panel','xray','engine','tool','sing-box','mita','work'):p.add_argument('--'+name,required=True)
    p.add_argument('--fixture-test-binary')
    p.add_argument('--child',action='store_true');a=p.parse_args()
    for name in ('panel','xray','engine','tool','sing_box','mita','work'):setattr(a,name,str(pathlib.Path(getattr(a,name)).resolve()))
    for name in ('panel','xray','engine','tool','sing_box','mita'):
        if not pathlib.Path(getattr(a,name)).is_file():raise SystemExit('Missing input binary: '+name)
    if os.geteuid()!=0:raise SystemExit('This test needs root for isolated namespaces')
    if a.child:return child(a)
    root=pathlib.Path(a.work);root.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='complete-',dir=root) as directory:
        work=pathlib.Path(directory);fixture=work/'fixture';fixture.mkdir()
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(work/'ca.key'),'-out',str(work/'ca.crt'),'-subj','/CN=Rovunet-test-only-CA','-days','2')
        run('openssl','req','-newkey','rsa:2048','-nodes','-keyout',str(work/'leaf.key'),'-out',str(work/'leaf.csr'),'-subj','/CN=n.example.com')
        (work/'ext').write_text('subjectAltName=DNS:n.example.com,DNS:www.cloudflare.com\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n')
        run('openssl','x509','-req','-in',str(work/'leaf.csr'),'-CA',str(work/'ca.crt'),'-CAkey',str(work/'ca.key'),'-CAcreateserial','-out',str(work/'leaf.crt'),'-days','1','-extfile',str(work/'ext'))
        env=dict(os.environ,ROVUNET_TEST_COMPLETE_FIXTURE=str(fixture),ROVUNET_TEST_COMPLETE_CERT=str(work/'leaf.crt'),ROVUNET_TEST_COMPLETE_KEY=str(work/'leaf.key'))
        # Separate invocations guarantee augmentation follows the original
        # fixture export, even when the test runner changes registration order.
        for fixture_test in ('TestExportCompleteCLIFixture','TestExportCompleteReplacementCLIFixture'):
            if a.fixture_test_binary:
                run(str(pathlib.Path(a.fixture_test_binary).resolve()),'-test.run','^'+fixture_test+'$',env=env)
            else:run('go','test','-count=1','-run','^'+fixture_test+'$','./internal/handlers',env=env)
        argv=[sys.executable,str(pathlib.Path(__file__).resolve()),'--child','--work',str(work)]
        for name in ('panel','xray','engine','tool','sing_box','mita'):argv+=['--'+name.replace('_','-'),getattr(a,name)]
        env=dict(os.environ,**{'ROVUNET_COMPLETE_PARENT_'+n.upper():os.readlink('/proc/self/ns/'+n) for n in ('mnt','net','pid')})
        result=subprocess.run(['unshare','--mount','--net','--pid','--mount-proc','--kill-child','--fork']+argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env)
        (root/'complete-setup-integration.log').write_bytes(result.stdout)
        calls=work/'systemd/calls'
        if calls.exists():shutil.copyfile(calls,root/'complete-setup-systemctl.log')
        print(result.stdout.decode())
        if result.returncode:
            if calls.exists():print('systemctl call trace (tail)\n'+calls.read_text()[-12000:])
            for file in sorted((work/'systemd').glob('*.log')):print(file.name+'\n'+file.read_text(errors='replace')[-4000:])
            if (work/'first-setup.log').exists():print((work/'first-setup.log').read_text())
            raise SystemExit(result.returncode)

if __name__=='__main__':main()
