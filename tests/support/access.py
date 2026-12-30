"""Test keys and Access-like tokens; also a program that prepares a server for a hand check.

python tests/support/access.py --home DIR [--minutes 60]
stores a new public key as the fetched key set of the server in DIR and prints a token for it.
"""

from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

TEAM = "example-team"
ISSUER = f"https://{TEAM}.cloudflareaccess.com"
CERTS_URL = f"{ISSUER}/cdn-cgi/access/certs"
AUD = "0123456789abcdef" * 4
SUB = "7c1d0e3a-0000-4000-8000-000000000001"
SUBJECT = f"{ISSUER} {SUB}"
DROP = object()  # claims(type=DROP): the claim is left out


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@functools.cache
def key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _number(value: int, size: int = 0) -> str:
    return b64url(value.to_bytes(size or (value.bit_length() + 7) // 8, "big"))


def jwk(private: Any, kid: str = "k1") -> dict[str, str]:
    numbers = private.public_key().public_numbers()
    if isinstance(private, ec.EllipticCurvePrivateKey):
        point = {"x": _number(numbers.x, 32), "y": _number(numbers.y, 32)}
        return {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid, **point}
    public = {"n": _number(numbers.n), "e": _number(numbers.e)}
    return {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, **public}


def claims(**over: Any) -> dict[str, Any]:
    now = int(time.time())
    found = {
        "aud": [AUD],
        "email": "alice@example.com",
        "exp": now + 3600,
        "iat": now,
        "nbf": now,
        "iss": ISSUER,
        "type": "app",
        "identity_nonce": "n0",
        "sub": SUB,
        "country": "XX",
        **over,
    }
    return {name: value for name, value in found.items() if value is not DROP}


def _sign(private: Any, alg: str, data: bytes) -> bytes:
    if alg == "none":
        return b"unsigned"
    if alg == "HS256":  # the public key as a shared secret: the classic confusion
        pem = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return hmac.new(pem, data, hashlib.sha256).digest()
    if alg == "ES256":
        r, s = utils.decode_dss_signature(private.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    pad = padding.PKCS1v15()
    if alg == "PS256":
        pad = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    return private.sign(data, pad, hashes.SHA256())


def token(
    private: Any = None,
    *,
    kid: str | None = "k1",
    alg: str = "RS256",
    raw_payload: bytes | None = None,
    **over: Any,
) -> str:
    header = {"alg": alg, "typ": "JWT"} | ({} if kid is None else {"kid": kid})
    payload = raw_payload or json.dumps(claims(**over)).encode()
    signed = f"{b64url(json.dumps(header).encode())}.{b64url(payload)}"
    return f"{signed}.{b64url(_sign(private or key(), alg, signed.encode()))}"


def prefill(
    paths: Any, *privates: Any, fetched_at: float | None = None, url: str = CERTS_URL
) -> Path:
    """The store of the key set, as a good fetch would have left it."""
    path = paths.plugin_state_dir / "login-cloudflare" / "keys.json"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys = [jwk(private, f"k{number}") for number, private in enumerate(privates, 1)]
    stamp = time.time() if fetched_at is None else fetched_at
    document = {"v": 1, "rev": 1, "url": url, "fetched_at": stamp, "failed_at": None, "keys": keys}
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    return path


def main() -> None:
    from orberad.kernel.paths import Paths

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", required=True, help="the server's ORBERAD_HOME")
    parser.add_argument("--minutes", type=float, default=60, help="0 makes an expired token")
    args = parser.parse_args()
    paths = Paths.from_env({"ORBERAD_HOME": args.home})
    paths.ensure()
    prefill(paths, key())
    now = int(time.time())
    # past the leeway, so that 0 minutes is expired at once
    until = now + int(args.minutes * 60) if args.minutes > 0 else now - 120
    print(token(exp=until))


if __name__ == "__main__":
    main()
