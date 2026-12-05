"""A tiny logging reverse proxy for verify.sh (standard library only).

Listens on 127.0.0.1:<port>, forwards every request over HTTPS to an upstream chosen by path, streams the response
back, and logs one JSON line per request to stderr: method, path, which kind of credential was sent (never its value)
and the upstream status. With --swap, an Authorization header carrying the surrogate is replaced by the real token
read from the environment variable SLUSS_REAL_TOKEN (set by verify.sh from the Keychain; never printed).
"""

import http.client
import http.server
import json
import os
import socketserver
import sys

SURROGATE = "sk-ant-oat01-sluss-surrogate"
HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "host",
       "accept-encoding"}


def upstream_for(path, default):
    if path.startswith("/backend-api"):
        return "chatgpt.com"
    return default


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream = "api.anthropic.com"
    swap = False

    def log_message(self, *a):
        pass

    def handle_one(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        kind = "none"
        if auth.lower().startswith("bearer "):
            tok = auth[7:]
            kind = "bearer:surrogate" if tok == SURROGATE else (
                "bearer:oauth" if tok.startswith("sk-ant-oat") else "bearer:other")
        if headers.get("x-api-key"):
            kind = "x-api-key"
        swapped = False
        if self.swap and kind == "bearer:surrogate" and os.environ.get("SLUSS_REAL_TOKEN"):
            for k in list(headers):
                if k.lower() == "authorization":
                    del headers[k]
            headers["Authorization"] = "Bearer " + os.environ["SLUSS_REAL_TOKEN"]
            swapped = True
        host = upstream_for(self.path, self.upstream)
        status = 0
        try:
            c = http.client.HTTPSConnection(host, timeout=120)
            c.request(self.command, self.path, body=body, headers=headers)
            r = c.getresponse()
            status = r.status
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() not in HOP and k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while True:
                chunk = r.read1(8192) if hasattr(r, "read1") else r.read(8192)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except Exception as e:  # report, never the request's content
            status = "error: " + type(e).__name__
            try:
                self.send_error(502)
            except Exception:
                pass
        print(json.dumps({"method": self.command, "path": self.path.split("?")[0], "upstream": host,
                          "credential": kind, "swapped": swapped, "status": status}), file=sys.stderr, flush=True)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_one


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    port = int(sys.argv[1])
    Handler.upstream = sys.argv[2] if len(sys.argv) > 2 else "api.anthropic.com"
    Handler.swap = "--swap" in sys.argv
    Server(("127.0.0.1", port), Handler).serve_forever()
