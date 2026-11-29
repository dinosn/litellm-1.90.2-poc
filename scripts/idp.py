#!/usr/bin/env python3
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization

PRIVATE_KEY = Path("/opt/poc/idp/private_key.pem").read_bytes()
PUBLIC_KEY = serialization.load_pem_private_key(PRIVATE_KEY, password=None).public_key()
NUMBERS = PUBLIC_KEY.public_numbers()


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def integer_bytes(value, size):
    return value.to_bytes(size, "big")


JWKS = {"keys": [{
    "kty": "RSA",
    "kid": "lab-key",
    "use": "sig",
    "alg": "RS256",
    "n": b64url(integer_bytes(NUMBERS.n, (NUMBERS.n.bit_length() + 7) // 8)),
    "e": b64url(integer_bytes(NUMBERS.e, (NUMBERS.e.bit_length() + 7) // 8)),
}]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        if self.path == "/healthz":
            body = {"ok": True}
        elif self.path == "/.well-known/jwks.json":
            body = JWKS
        elif self.path == "/.well-known/openid-configuration":
            body = {"issuer": "http://idp:8080", "jwks_uri": "http://idp:8080/.well-known/jwks.json"}
        else:
            self.send_error(404)
            return
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
