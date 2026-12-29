"""A private TLS server and DNS responder in the disconnected peer namespace."""
import os
import socket
import ssl
import sys

os.chdir(os.environ["LAB_DIR"])
peer = "11.0.0.2"
query = bytes.fromhex("000101000001000000000000") + b"\x03lab\x07invalid\0\0\1\0\1"
reply = query[:2] + bytes.fromhex("81800001000100000000") + query[12:]
reply += bytes.fromhex("c00c00010001000000010004") + socket.inet_aton(peer)
request = b"GET / HTTP/1.0\r\nHost: lab.invalid\r\n\r\n"
response = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"
socket.setdefaulttimeout(40 if sys.argv[1] == "server" else 4)
with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
    if sys.argv[1] == "server":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("cert", "key")
        udp.bind((peer, 53))
        tcp.bind((peer, 443))
        tcp.listen(1)
        data, address = udp.recvfrom(1024)
        assert address[0] == "11.0.0.1" and data == query
        udp.sendto(reply, address)
        conn, address = tcp.accept()
        assert address[0] == "11.0.0.1"
        with ctx.wrap_socket(conn, server_side=True) as tls:
            assert tls.makefile("rb").read(len(request)) == request
            tls.sendall(response)
    else:
        udp.connect((peer, 53))
        udp.send(query)
        assert udp.recv(1024) == reply
        tcp.connect((peer, 443))
        ctx = ssl.create_default_context(cafile="cert")
        with ctx.wrap_socket(tcp, server_hostname="lab.invalid") as tls:
            tls.sendall(request)
            assert tls.makefile("rb").read(len(response)) == response
