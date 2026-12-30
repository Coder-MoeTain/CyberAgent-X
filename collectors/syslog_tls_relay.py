"""TLS syslog relay to CyberAgent-X. Requires operator-provided certificates."""
import argparse
import json
import ssl
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer, StreamRequestHandler
from urllib.request import Request, urlopen


class RelayHandler(StreamRequestHandler):
    max_line = 8192
    max_batch = 100

    def handle(self):
        lines = []
        while len(lines) < self.max_batch:
            raw = self.rfile.readline(self.max_line + 2)
            if not raw:
                break
            if len(raw) > self.max_line + 1 or not raw.endswith(b"\n"):
                return
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                lines.append(line)
        if not lines:
            return
        payload = json.dumps({"source": self.server.source, "lines": lines}).encode()
        request = Request(
            self.server.api_url.rstrip("/") + "/api/v1/telemetry/syslog",
            data=payload,
            headers={
                "Authorization": "Bearer " + self.server.api_token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=10, context=ssl.create_default_context()) as response:
                self.wfile.write((str(response.status) + "\n").encode())
        except Exception:
            self.wfile.write(b"upstream-error\n")


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="TLS TCP syslog relay")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=6514)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--api-token", required=True)
    parser.add_argument("--source", default="syslog-tls-relay")
    args = parser.parse_args()
    if not args.api_url.startswith("https://"):
        parser.error("--api-url must use HTTPS")
    if not (1 <= args.port <= 65535):
        parser.error("invalid port")
    server = Server((args.listen, args.port), RelayHandler)
    server.api_url = args.api_url
    server.api_token = args.api_token
    server.source = args.source
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        print(f"TLS syslog relay listening on {args.listen}:{args.port}")
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
