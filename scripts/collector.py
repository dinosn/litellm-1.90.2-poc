#!/usr/bin/env python3
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

EVENTS = []
LOCK = threading.Lock()
MAX_EVENTS = 2000


class Handler(BaseHTTPRequestHandler):
    server_version = "LabCollector/1.0"

    def log_message(self, fmt, *args):
        return

    def _record(self, body=b""):
        with LOCK:
            EVENTS.append({
                "id": len(EVENTS) + 1,
                "time": time.time(),
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("utf-8", "replace"),
            })
            if len(EVENTS) > MAX_EVENTS:
                del EVENTS[:-MAX_EVENTS]

    def _json(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/healthz":
            self._json(200, {"ok": True})
            return
        if self.path.startswith("/events"):
            with LOCK:
                self._json(200, list(EVENTS))
            return
        self._record()
        if self.path.startswith("/common/discovery/instance"):
            self._json(200, {
                "tenant_discovery_endpoint": "https://collector/11111111-1111-1111-1111-111111111111/v2.0/.well-known/openid-configuration",
                "api-version": "1.1",
                "metadata": [{
                    "preferred_network": "login.microsoftonline.com",
                    "preferred_cache": "login.microsoftonline.com",
                    "aliases": ["login.microsoftonline.com", "collector"],
                }],
            })
            return
        if ".well-known/openid-configuration" in self.path:
            tenant = self.path.split("/", 2)[1]
            base = f"https://collector/{tenant}"
            self._json(200, {
                "issuer": f"{base}/v2.0",
                "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token",
                "jwks_uri": "https://collector/common/discovery/keys",
                "response_types_supported": ["code", "id_token"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email"],
                "claims_supported": ["sub", "iss", "aud", "exp", "iat"],
            })
            return
        if self.path.startswith("/common/discovery/keys"):
            self._json(200, {"keys": []})
            return
        self._json(200, {"ok": True})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self._record(body)
        if self.path.endswith("/oauth2/v2.0/token"):
            form = parse_qs(body.decode("utf-8", "replace"))
            client_id = form.get("client_id", ["unknown"])[0]
            self._json(400, {
                "error": "invalid_client",
                "error_description": f"AADSTS700016: Application with identifier '{client_id}' was not found in the lab directory.",
            })
            return
        if "/token" in self.path:
            self._json(200, {
                "access_token": "lab-access-token-ONLY-SYNTHETIC",
                "expires_in": 3600,
                "token_type": "Bearer",
            })
            return
        if self.path.startswith("/control/"):
            self._json(200, {"ok": True})
            return
        self._json(200, {
            "id": "chatcmpl-lab",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "gpt-4",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "LAB_OK"},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })


if __name__ == "__main__":
    https_server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/opt/poc/tls/server.crt", "/opt/poc/tls/server.key")
    https_server.socket = context.wrap_socket(https_server.socket, server_side=True)
    threading.Thread(target=https_server.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
