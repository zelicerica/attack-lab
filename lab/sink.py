"""Stands in for the upload site file.io, inside the sealed lab. It counts what arrives and throws it away."""
import http.server, ssl, time
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(s):
        n = size = int(s.headers.get("Content-Length") or 0)
        while n > 0: n -= len(s.rfile.read(min(n, 65536)) or b"x" * n)
        open("/srv/received.log", "a").write(f"{time.time():.3f} {s.client_address[0]} {size}\n")
        s.send_response(200); s.end_headers(); s.wfile.write(b"ok\n")
    do_GET = lambda s: (s.send_response(200), s.end_headers(), s.wfile.write(b"ok\n"))
    log_message = lambda *a: None
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/keys/site.crt", "/keys/site.key")
srv.socket = c.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
