#!/usr/bin/python3
import os, pathlib, signal, shlex, subprocess, sys, time
args = sys.argv[1:]
verb, unit = args[0], args[-1]
runtime=pathlib.Path('/run/rovunet-systemd-fixture')
runtime.mkdir(exist_ok=True)
prefix='rovunet-openvpn-internet@'
template=pathlib.Path('/etc/systemd/system')/(prefix+'.service')
def pid():
    try:
        p = int((runtime/unit).read_text())
        if pathlib.Path('/proc',str(p),'stat').read_text().rsplit(')',1)[1].split()[0] != 'Z':
            return p
    except (OSError,ValueError): pass
    return 0
if verb in ('daemon-reload','list-units','list-unit-files'): sys.exit(0)
if verb=='show':
    print('FragmentPath='+str(template))
    print('DropInPaths=')
    print('MainPID='+str(pid()))
    print('ActiveState='+('active' if pid() else 'inactive'))
elif verb=='enable':
    (runtime/(unit+'.enabled')).touch()
elif verb=='is-enabled':
    sys.exit(0 if (runtime/(unit+'.enabled')).is_file() else 1)
elif verb=='stop':
    p=pid()
    if p:
        os.kill(p,signal.SIGTERM)
        end=time.monotonic()+7
        while pid() and time.monotonic()<end: time.sleep(.025)
        if pid(): sys.exit(1)
elif verb=='start':
    assert unit.startswith(prefix)
    start=next(line.removeprefix('ExecStart=') for line in template.read_text().splitlines() if line.startswith('ExecStart='))
    with (runtime/'service.log').open('ab') as log:
        proc=subprocess.Popen(shlex.split(start.replace('%i',unit.removeprefix(prefix).removesuffix('.service'))),stdout=log,stderr=log,start_new_session=True)
    (runtime/unit).write_text(str(proc.pid))
else: sys.exit(2)
