"""Actual pinned Mihomo server/client within the isolated CI network namespace."""
import os, sys, pathlib, tempfile, subprocess, json, urllib.parse, time, socket, threading, http.server

panel, archive = sys.argv[1:]
def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
def get(port, target, good):
    cmd=["curl","--noproxy","","--fail","--silent","--max-time","4","--proxy",f"socks5h://127.0.0.1:{port}",target]
    p=subprocess.run(cmd,capture_output=True)
    return p.returncode==0 and p.stdout==b"rovunet-trusttunnel-fixture" if good else p.returncode!=0
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b"rovunet-trusttunnel-fixture")
    def log_message(self,*args): pass
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp)
    run("ip","link","set","lo","up")
    run("ip","addr","add","93.184.216.34/32","dev","lo")
    run(panel,"core-trusttunnel-runtime","--archive",archive)
    engine="/var/lib/rovunet-trusttunnel/mihomo"
    # Prove runtime tampering cannot be accepted by the installer.
    with open(engine,"ab") as f:f.write(b"broken")
    assert subprocess.run([panel,"core-trusttunnel-runtime","--archive",archive],capture_output=True).returncode!=0
    with open(engine,"rb+") as f:f.truncate(f.seek(0,2)-6)
    run(panel,"core-trusttunnel-runtime","--archive",archive)
    key, cert=str(root/"key.pem"),str(root/"cert.pem")
    run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=vpn.example.test","-addext","subjectAltName=DNS:vpn.example.test","-keyout",key,"-out",cert)
    env=dict(os.environ,SSL_CERT_FILE=cert,DISABLE_LOOPBACK_DETECTOR="1",SAFE_PATHS=cert+":"+key,SKIP_SAFE_PATH_CHECK="false")
    public=http.server.ThreadingHTTPServer(("93.184.216.34",18080),Handler)
    private=http.server.ThreadingHTTPServer(("127.0.0.1",18080),Handler)
    for service in (public,private):threading.Thread(target=service.serve_forever,daemon=True).start()
    for i,proto in enumerate(("trusttunnel","trusttunnel-quic")):
        d=root/proto
        port=19443+i
        run(panel,"core-plan","--protocol",proto,"--host","127.0.0.1","--sni","vpn.example.test","--cert",cert,"--key",key,"--port",str(port),"--output",str(d))
        uri=urllib.parse.urlsplit((d/"device-001.txt").read_text().strip())
        run(engine,"-t","-d",str(d),"-f",str(d/"server.json"),env=env)
        fixture=json.loads((d/"server.json").read_text());fixture["log-level"]="debug";(d/"server.json").write_text(json.dumps(fixture))
        processes=[]
        try:
            server=subprocess.Popen([engine,"-d",str(d),"-f",str(d/"server.json")],stdout=None,stderr=None,env=env);processes.append(server)
            time.sleep(.8);assert server.poll() is None,"server exited"
            for j,case in enumerate(("good","wrong-password","wrong-name")):
                c=root/f"{proto}-{case}";c.mkdir()
                p=19000+i*10+j
                proxy={"name":"test","type":"trusttunnel","server":"127.0.0.1","port":port,"username":uri.username,"password":uri.password if case!="wrong-password" else "wrong","sni":"vpn.example.test" if case!="wrong-name" else "wrong.example.test","skip-cert-verify":False,"udp":True,"quic":i==1}
                config={"mixed-port":p,"allow-lan":False,"bind-address":"127.0.0.1","mode":"rule","log-level":"debug","proxies":[proxy],"rules":["MATCH,test"]}
                f=c/"config.json";f.write_text(json.dumps(config))
                client=subprocess.Popen([engine,"-d",str(c),"-f",str(f)],stdout=None,stderr=None,env=env);processes.append(client)
                for _ in range(40):
                    assert client.poll() is None,"client exited"
                    try:
                        with socket.create_connection(("127.0.0.1",p),.2):break
                    except OSError:time.sleep(.1)
                else:raise AssertionError("client did not start")
                assert get(p,"http://93.184.216.34:18080/",case=="good"),(proto,case)
                if case=="good":assert get(p,"http://127.0.0.1:18080/",False),(proto,"private destination")
            print(proto+": authenticated transport and rejection tests passed",flush=True)
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
