"""Pretends to be every upstream host; logs what reached it."""
import http.server, ssl, sys

LOG = sys.argv[3]


class H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        with open(LOG, "a") as f:
            f.write(f"{self.command} {self.headers.get('host')}{self.path} auth={self.headers.get('authorization')}\n")
        body = b'{"token": "tid=STUBSESSION"}' if "copilot_internal" in self.path else b"{}"
        if self.path == "/v1/models":  # LiteLLM's model list
            body = b'{"data": [{"id": "stub-model"}]}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _any


srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
