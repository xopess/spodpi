import http.server
from pathlib import Path
import socketserver
import ssl
import struct
import sys

root, cert, key, mode = sys.argv[1:]
root = Path(root)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)

def dns_response(query):
    response = bytearray(query)
    response[2] |= 0x80
    return response

class HttpHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path != "/dns-query":
            self.send_error(404)
            return
        response = dns_response(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        name = self.path.rsplit("/", 1)[-1]
        path = root / name
        if not path.is_file():
            self.send_error(404)
            return
        data = path.read_bytes()
        self.send_response(200)
        declared = len(data) + 20 if (root / "short").exists() and name.endswith(".AppImage") else len(data)
        self.send_header("Content-Length", str(declared))
        self.end_headers()
        self.wfile.write(data)

class TlsDnsHandler(socketserver.StreamRequestHandler):
    def handle(self):
        with (root / "connections").open("ab") as connections:
            connections.write(b".")
        for _ in range(2 if mode == "dot-persistent" else 1):
            size = self.rfile.read(2)
            if len(size) != 2:
                return
            output = dns_response(self.rfile.read(struct.unpack("!H", size)[0]))
            self.wfile.write(struct.pack("!H", len(output)) + output)

server_type, handler = ((http.server.ThreadingHTTPServer, HttpHandler) if mode == "http"
                        else (socketserver.ThreadingTCPServer, TlsDnsHandler))
with server_type(("127.0.0.1", 0), handler) as server:
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    print(server.server_address[1], flush=True)
    server.serve_forever()
