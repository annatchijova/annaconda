"""Identity from any OpenID Connect issuer — and every way a token must fail.

Keys are generated per test run; tokens are signed with PyJWT exactly as an
issuer would. Each attack below is a concrete token an attacker could send,
and each must leave the principal *asserted*, never authenticated.
"""

import json
import time

import pytest

jwt = pytest.importorskip("jwt")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from jwt.algorithms import ECAlgorithm, RSAAlgorithm  # noqa: E402

from agent import oidc, principal as pr  # noqa: E402

ISS = "https://idp.example.test/realms/dfir"
OTHER_ISS = "https://evil.example.test"
AUD = "https://annaconda.example.test"
SUB = "6f1c0a52-subject"


def _rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(private, kid, alg):
    algo = RSAAlgorithm if alg == "RS256" else ECAlgorithm
    pub = json.loads(algo.to_jwk(private.public_key()))
    pub.update({"kid": kid, "use": "sig", "alg": alg})
    return pub


RSA_KEY = _rsa()
EC_KEY = ec.generate_private_key(ec.SECP256R1())


def _token(key=RSA_KEY, alg="RS256", kid="k1", **claims):
    now = int(time.time())
    body = {"iss": ISS, "aud": AUD, "sub": SUB, "iat": now, "exp": now + 300}
    body.update(claims)
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


@pytest.fixture()
def idp(tmp_path, monkeypatch):
    """A configured issuer whose keys come from a local JWKS file."""
    jwks = {"keys": [_jwk(RSA_KEY, "k1", "RS256"), _jwk(EC_KEY, "e1", "ES256")]}
    path = tmp_path / "idp.jwks.json"
    path.write_text(json.dumps(jwks))
    monkeypatch.setenv("VIGIA_OIDC_ISSUERS", ISS)
    monkeypatch.setenv("VIGIA_OIDC_JWKS_FILES", f"{ISS}={path}")
    monkeypatch.setenv("VIGIA_EXPECTED_AUDIENCE", AUD)
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER",
                       f"{ISS}|{SUB}:forensics,analyst@example.test:soc")
    oidc.KEYS.clear()
    yield path
    oidc.KEYS.clear()


def _resolve(token):
    return pr.resolve(authorization_header=f"Bearer {token}",
                      default_department="incident-response")


# --- what must work ---------------------------------------------------------

def test_a_rostered_issuer_and_subject_authenticates(idp):
    p = _resolve(_token())
    assert p["authenticated"] is True
    assert p["department"] == "forensics"
    assert p["identity"] == f"{ISS}|{SUB}"


def test_es256_tokens_are_accepted(idp):
    p = _resolve(_token(key=EC_KEY, alg="ES256", kid="e1"))
    assert p["authenticated"] is True


def test_a_proven_email_authenticates_through_the_email_roster(idp, monkeypatch):
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER", "analyst@example.test:soc")
    p = _resolve(_token(email="Analyst@Example.test", email_verified=True))
    assert p["authenticated"] is True and p["department"] == "soc"
    assert p["identity"] == "analyst@example.test"


def test_require_authenticated_admits_a_verified_oidc_identity(idp, monkeypatch):
    monkeypatch.setenv("VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL", "true")
    assert pr.enforce(_resolve(_token()))["authenticated"] is True


# --- what must not ----------------------------------------------------------

def test_an_unproven_email_does_not_match_the_email_roster(idp, monkeypatch):
    """Many issuers omit email_verified, and some let users pick the address.
    Require a literal boolean from every issuer."""
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER", "analyst@example.test:soc")
    for claims in ({"email": "analyst@example.test"},
                   {"email": "analyst@example.test", "email_verified": False},
                   {"email": "analyst@example.test", "email_verified": "true"}):
        p = _resolve(_token(**claims))
        assert p["authenticated"] is False, claims
        assert p["identity"] == f"{ISS}|{SUB}"  # what we did verify is recorded


@pytest.mark.parametrize("claims", [
    {"aud": "https://some-other-service.test"},     # confused deputy
    {"exp": int(time.time()) - 3600},               # expired
    {"nbf": int(time.time()) + 3600},               # not yet valid
    {"exp": None},                                  # no expiry at all
    {"sub": None},                                  # no subject
])
def test_claims_that_fail_validation_leave_the_principal_asserted(idp, claims):
    p = _resolve(_token(**claims))
    assert p["authenticated"] is False and p["identity"] is None


def test_an_unlisted_issuer_is_not_verified_even_if_well_signed(idp, monkeypatch):
    monkeypatch.setattr(pr, "verify_identity_token",
                        lambda token: pytest.fail("unexpected Google lookup"))
    assert oidc.verify(_token(iss=OTHER_ISS)) is None
    assert _resolve(_token(iss=OTHER_ISS))["authenticated"] is False


def test_a_token_signed_by_someone_elses_key_fails(idp):
    assert oidc.verify(_token(key=_rsa())) is None


# The refusal tests below also pin WHICH layer refused: PyJWT would reject
# most of these on its own, so asserting only "None" would let the explicit
# checks in agent/oidc.py be deleted unnoticed (found by mutation testing).

def test_alg_none_is_refused(idp, caplog):
    body = {"iss": ISS, "aud": AUD, "sub": SUB, "exp": int(time.time()) + 300}
    token = jwt.encode(body, None, algorithm="none", headers={"kid": "k1"})
    with caplog.at_level("WARNING", logger="annaconda.oidc"):
        assert oidc.verify(token) is None
    assert "uses algorithm 'none' — refused" in caplog.text


def test_hmac_with_the_public_key_as_secret_is_refused(idp, caplog):
    """Algorithm confusion: sign HS256 using the issuer's *public* key bytes."""
    import base64
    jwk = _jwk(RSA_KEY, "k1", "RS256")
    secret = base64.urlsafe_b64decode(jwk["n"] + "==")
    body = {"iss": ISS, "aud": AUD, "sub": SUB, "exp": int(time.time()) + 300}
    header = {"alg": "HS256", "typ": "JWT", "kid": "k1"}
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=")  # noqa: E731
    import hashlib
    import hmac
    signing_input = enc(header) + b"." + enc(body)
    sig = base64.urlsafe_b64encode(
        hmac.new(secret, signing_input, hashlib.sha256).digest()).rstrip(b"=")
    with caplog.at_level("WARNING", logger="annaconda.oidc"):
        assert oidc.verify((signing_input + b"." + sig).decode()) is None
    assert "uses algorithm 'HS256' — refused" in caplog.text


def test_a_key_type_that_does_not_match_the_algorithm_is_refused(idp, caplog):
    # Claims ES256 but points at the RSA key's kid.
    with caplog.at_level("WARNING", logger="annaconda.oidc"):
        assert oidc.verify(_token(key=EC_KEY, alg="ES256", kid="k1")) is None
    assert "does not match algorithm ES256 — refused" in caplog.text


def test_an_unknown_kid_or_missing_kid_with_several_keys_is_refused(idp):
    assert oidc.verify(_token(kid="nope")) is None
    now = int(time.time())
    no_kid = jwt.encode({"iss": ISS, "aud": AUD, "sub": SUB, "exp": now + 300},
                        RSA_KEY, algorithm="RS256")
    assert oidc.verify(no_kid) is None  # two keys published: refuse to guess


def test_no_audience_configured_means_no_authentication(idp, monkeypatch):
    monkeypatch.delenv("VIGIA_EXPECTED_AUDIENCE")
    assert oidc.verify(_token()) is None
    assert _resolve(_token())["authenticated"] is False


def test_a_verified_identity_outside_the_roster_stays_asserted(idp, monkeypatch):
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER", "")
    p = _resolve(_token())
    assert p["authenticated"] is False
    assert p["identity"] == f"{ISS}|{SUB}"
    assert p["department"] == "incident-response"


# --- discovery --------------------------------------------------------------

@pytest.fixture()
def discovered(monkeypatch):
    monkeypatch.setenv("VIGIA_OIDC_ISSUERS", ISS)
    monkeypatch.delenv("VIGIA_OIDC_JWKS_FILES", raising=False)
    monkeypatch.setenv("VIGIA_EXPECTED_AUDIENCE", AUD)
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER", f"{ISS}|{SUB}:forensics")
    served = {"discovery": {"issuer": ISS, "jwks_uri": ISS + "/certs"},
              "jwks": {"keys": [_jwk(RSA_KEY, "k1", "RS256")]}, "fetches": []}

    def fake_get(url):
        served["fetches"].append(url)
        if urllib_scheme(url) != "https":
            raise ValueError("non-https")
        if url.endswith("/.well-known/openid-configuration"):
            return served["discovery"]
        if url == served["discovery"]["jwks_uri"]:
            return served["jwks"]
        raise ValueError(url)

    monkeypatch.setattr(oidc, "_https_get_json", fake_get)
    oidc.KEYS.clear()
    yield served
    oidc.KEYS.clear()


def urllib_scheme(url):
    import urllib.parse
    return urllib.parse.urlsplit(url).scheme


def test_discovery_finds_the_keys(discovered):
    assert _resolve(_token())["authenticated"] is True
    assert discovered["fetches"][0].endswith("/.well-known/openid-configuration")


def test_a_discovery_document_for_another_issuer_is_refused(discovered):
    discovered["discovery"]["issuer"] = OTHER_ISS
    assert oidc.verify(_token()) is None


def test_the_real_fetcher_refuses_plain_http():
    with pytest.raises(ValueError, match="non-https"):
        oidc._https_get_json("http://idp.example.test/.well-known/openid-configuration")


def test_a_rotated_key_is_picked_up_with_one_bounded_refetch(discovered):
    assert oidc.verify(_token()) is not None
    new_key = _rsa()
    discovered["jwks"] = {"keys": [_jwk(new_key, "k2", "RS256")]}
    before = len(discovered["fetches"])
    assert oidc.verify(_token(key=new_key, kid="k2")) is not None
    assert len(discovered["fetches"]) == before + 2  # discovery + jwks, once
    # Junk kids right after do not trigger another fetch.
    for _ in range(5):
        assert oidc.verify(_token(key=new_key, kid="junk")) is None
    assert len(discovered["fetches"]) == before + 2


# --- the Google path is unchanged -------------------------------------------

def test_non_oidc_tokens_still_go_through_the_google_verifier(idp, monkeypatch):
    monkeypatch.setattr(pr, "verify_identity_token",
                        lambda token: "analyst@example.test")
    p = _resolve("an-opaque-google-token")
    assert p["authenticated"] is True and p["department"] == "soc"


# --- end to end through the service ----------------------------------------

def test_the_sweep_runs_as_a_verified_oidc_identity(idp, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from service import app as app_mod
    from service.case_store import MemoryCaseStore

    monkeypatch.setenv("VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL", "true")
    monkeypatch.setenv("VIGIA_DEPARTMENT_ROSTER", f"{ISS}|{SUB}:incident-response")
    monkeypatch.setattr(app_mod, "_CASE_STORE", MemoryCaseStore())
    app_mod._RATE_HITS.clear()
    with TestClient(app_mod.app) as client:
        headers = {"Authorization": f"Bearer {_token()}"}
        client.post("/cases", headers=headers,
                    json={"case_id": "OIDC-1", "examiner_id": "e",
                          "scenario": "attack"}).raise_for_status()
        assert client.post("/tasks/sweep", json={}).status_code == 403
        r = client.post("/tasks/sweep", json={},
                        headers={"Authorization": f"Bearer {_token()}"})
        assert r.status_code == 200, r.text
        journal = client.get("/cases/OIDC-1/mission", headers=headers).json()["journal"]
        health = client.get("/health").json()
    begin = [e for e in journal if e["action"] == "begin_cycle"]
    assert begin and begin[0]["detail"]["principal"]["authenticated"] is True
    assert begin[0]["detail"]["principal"]["identity"] == f"{ISS}|{SUB}"
    assert health["identity_issuers"]["oidc"] == [ISS]


def test_cold_unknown_key_does_not_repeat_discovery(discovered):
    for _ in range(3):
        assert oidc.verify(_token(kid="unknown")) is None
    assert len(discovered["fetches"]) == 2


@pytest.mark.parametrize("metadata", [
    {"use": "enc"}, {"key_ops": ["sign"]}, {"key_ops": "verify"},
])
def test_key_usage_must_permit_verification(discovered, metadata):
    discovered["jwks"]["keys"][0].update(metadata)
    assert oidc.verify(_token()) is None


def test_expired_keys_are_not_reused_during_an_outage(monkeypatch):
    cache = oidc._KeyCache()
    clock = [0]
    loads = []

    def load(issuer):
        loads.append(issuer)
        if len(loads) == 2:
            raise OSError("offline")
        return {"keys": [{"kid": "one"}]}

    monkeypatch.setattr(oidc, "time", type("Clock", (), {"monotonic": lambda: clock[0]}))
    monkeypatch.setattr(cache, "_load", load)
    assert cache.jwk(ISS, "one")
    clock[0] += oidc.KEY_TTL_S + 1
    with pytest.raises(OSError):
        cache.jwk(ISS, "one")
    assert cache.jwk(ISS, "one") is None
    assert len(loads) == 2
    clock[0] += oidc.REFETCH_MIN_INTERVAL_S
    assert cache.jwk(ISS, "one")


def test_one_issuer_does_not_block_another(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    cache = oidc._KeyCache()
    started, release = Event(), Event()

    def load(issuer):
        if issuer == ISS:
            started.set()
            release.wait(timeout=5)
        return {"keys": [{"kid": "one"}]}

    monkeypatch.setattr(cache, "_load", load)
    with ThreadPoolExecutor(max_workers=2) as pool:
        slow = pool.submit(cache.jwk, ISS, "one")
        try:
            assert started.wait(timeout=2)
            assert pool.submit(cache.jwk, OTHER_ISS, "one").result(timeout=2)
        finally:
            release.set()
        assert slow.result()
