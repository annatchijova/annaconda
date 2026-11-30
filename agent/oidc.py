"""Verify identity tokens from any OpenID Connect issuer, not only Google.

``agent/principal.py`` decides *what* a verified identity may do (the roster
maps it to a department; the catalog decides what that department may task).
This module answers only *whether* a token is a genuine, current identity
token from an issuer this deployment trusts, minted for this service.

Configuration (environment):

``VIGIA_OIDC_ISSUERS``
    Comma-separated issuer identifiers, exactly as they appear in the tokens'
    ``iss`` claim (e.g. ``https://idp.example.org/realms/dfir``). A token whose
    ``iss`` is not in this list is not verified here.
``VIGIA_OIDC_JWKS_FILES``
    Optional, comma-separated ``issuer=path`` pairs: a local JWKS file for that
    issuer, for air-gapped deployments or pinned keys. Issuers without one use
    OIDC discovery (``<issuer>/.well-known/openid-configuration``) over https.
``VIGIA_EXPECTED_AUDIENCE``
    Required, shared with the Google path: the ``aud`` this service accepts.
    Without it nothing is verified (a token for another service must never
    authenticate here — the confused-deputy case).

What is enforced, and why:

- **Algorithms**: RS256 and ES256 only, and the key's type must match the
  algorithm. ``none`` and every HMAC algorithm are refused, so a public key
  can never be used as an HMAC secret (algorithm confusion).
- **Claims**: ``iss`` must equal the issuer the keys came from; ``aud``,
  ``exp`` and ``sub`` are required; ``exp``/``nbf``/``iat`` are checked with
  a bounded clock skew (60 s).
- **Keys**: discovery and JWKS are fetched over https only; the discovery
  document must name the same issuer it was fetched for. Keys are cached for
  an hour; an unknown ``kid`` triggers at most one refetch per minute, which
  follows a key rotation without letting junk tokens hammer the issuer.
- **Failure is never success**: any error — network, parsing, signature,
  claim — returns ``None``, which the caller treats exactly like no token.

Signature verification is PyJWT over ``cryptography`` (PyCA): identity is a
security boundary, and hand-written signature checks have no place on it.
None of this is on the sealed path; a verified identity never touches a
verdict, it only decides who may task the fleet.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.parse
import urllib.request
from typing import Optional

log = logging.getLogger("annaconda.oidc")

ISSUERS_ENV = "VIGIA_OIDC_ISSUERS"
JWKS_FILES_ENV = "VIGIA_OIDC_JWKS_FILES"
AUDIENCE_ENV = "VIGIA_EXPECTED_AUDIENCE"

ALLOWED_ALGORITHMS = {"RS256": "RSA", "ES256": "EC"}
CLOCK_SKEW_S = 60
KEY_TTL_S = 3600
REFETCH_MIN_INTERVAL_S = 60
HTTP_TIMEOUT_S = 5


def configured_issuers() -> list[str]:
    raw = os.environ.get(ISSUERS_ENV, "")
    return [i.strip() for i in raw.split(",") if i.strip()]


def _jwks_files() -> dict:
    out = {}
    for pair in os.environ.get(JWKS_FILES_ENV, "").split(","):
        if not pair.strip():
            continue
        issuer, sep, path = pair.partition("=")
        if sep and issuer.strip() and path.strip():
            out[issuer.strip()] = path.strip()
        else:
            log.warning("%s entry %r is not issuer=path — ignored",
                        JWKS_FILES_ENV, pair)
    return out


def unverified_issuer(token: str) -> Optional[str]:
    """The ``iss`` a token *claims*, read without verifying anything.

    Used only to route the token to the right verifier; the claim is then
    checked against the keys of that issuer, so lying here gains nothing."""
    try:
        import jwt
        claims = jwt.decode(token, options={"verify_signature": False})
    except Exception:  # noqa: BLE001 — not a JWT at all
        return None
    iss = claims.get("iss")
    return iss if isinstance(iss, str) else None


# --- key material -----------------------------------------------------------

def _https_get_json(url: str) -> dict:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError(f"refusing non-https URL {url!r}")
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as resp:
        return json.loads(resp.read())


class _KeyCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._keys: dict[str, tuple[float, dict]] = {}   # iss -> (fetched_at, jwks)
        self._last_refetch: dict[str, float] = {}

    def clear(self) -> None:
        with self._lock:
            self._keys.clear()
            self._last_refetch.clear()

    def _load(self, issuer: str) -> dict:
        path = _jwks_files().get(issuer)
        if path:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        discovery = _https_get_json(
            issuer.rstrip("/") + "/.well-known/openid-configuration")
        if discovery.get("issuer") != issuer:
            raise ValueError(f"discovery document names issuer "
                             f"{discovery.get('issuer')!r}, not {issuer!r}")
        jwks_uri = discovery.get("jwks_uri")
        if not isinstance(jwks_uri, str):
            raise ValueError("discovery document has no jwks_uri")
        return _https_get_json(jwks_uri)

    def jwk(self, issuer: str, kid: Optional[str]) -> Optional[dict]:
        now = time.monotonic()
        with self._lock:
            cached = self._keys.get(issuer)
            if cached is None or now - cached[0] > KEY_TTL_S:
                cached = (now, self._load(issuer))
                self._keys[issuer] = cached
            key = _select(cached[1], kid)
            if key is not None:
                return key
            # Unknown kid: the issuer may have rotated. Refetch, but not more
            # than once a minute per issuer.
            if now - self._last_refetch.get(issuer, -REFETCH_MIN_INTERVAL_S) \
                    < REFETCH_MIN_INTERVAL_S:
                return None
            self._last_refetch[issuer] = now
            cached = (now, self._load(issuer))
            self._keys[issuer] = cached
            return _select(cached[1], kid)


def _select(jwks: dict, kid: Optional[str]) -> Optional[dict]:
    keys = [k for k in (jwks.get("keys") or []) if isinstance(k, dict)]
    if kid is not None:
        matches = [k for k in keys if k.get("kid") == kid]
    else:
        # A token without kid is only acceptable when the issuer publishes a
        # single signing key; otherwise which key to try would be a guess.
        matches = keys if len(keys) == 1 else []
    return matches[0] if len(matches) == 1 else None


KEYS = _KeyCache()


# --- verification -----------------------------------------------------------

def verify(token: str) -> Optional[dict]:
    """Verify an identity token from a configured issuer. Claims, or None."""
    issuers = configured_issuers()
    audience = os.environ.get(AUDIENCE_ENV, "").strip()
    if not token or not issuers:
        return None
    if not audience:
        log.warning("%s is not set — refusing to verify identity tokens",
                    AUDIENCE_ENV)
        return None
    try:
        import jwt
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ALLOWED_ALGORITHMS:
            log.warning("identity token uses algorithm %r — refused", alg)
            return None
        issuer = unverified_issuer(token)
        if issuer not in issuers:
            return None
        jwk = KEYS.jwk(issuer, header.get("kid"))
        if jwk is None:
            log.warning("no unique signing key for kid %r from %s",
                        header.get("kid"), issuer)
            return None
        if jwk.get("kty") != ALLOWED_ALGORITHMS[alg]:
            log.warning("key type %r does not match algorithm %s — refused",
                        jwk.get("kty"), alg)
            return None
        if jwk.get("alg") not in (None, alg):
            log.warning("key is published for %r, token says %s — refused",
                        jwk.get("alg"), alg)
            return None
        key = jwt.PyJWK(jwk, algorithm=alg).key
        claims = jwt.decode(
            token, key, algorithms=[alg], audience=audience, issuer=issuer,
            leeway=CLOCK_SKEW_S,
            options={"require": ["exp", "iss", "aud", "sub"]})
    except Exception as exc:  # noqa: BLE001 — any failure is a failure to verify
        log.warning("identity token could not be verified (%s)", exc)
        return None
    return claims
