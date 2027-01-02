"""Who is asking, and whether we actually know.

The enterprise catalog (agent/catalog.py) is a real gate: it decides which
department may task which agent, over which data, in which region. But a gate
is only as good as the identity in front of it, and until now the department
arrived in a request body — anybody could type `forensics`.

This module resolves the *principal* behind a tasking and, crucially, records
how confident we are about it:

    authenticated  an identity token was presented and verified — from Google,
                   or from any OpenID Connect issuer the deployment trusts
                   (agent/oidc.py) — and its subject maps to a department in
                   the deployment's roster
    asserted       the department was claimed with no verified identity

Both are allowed to run by default, because the public demo has no identity
provider in front of it — but they are never conflated. The principal travels
into the cycle and is sealed into the case's mission journal, so a record shows
who ran a cycle and whether that claim was verified. Set
``VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL=true`` and an asserted principal is
refused outright: that is the production posture, and it is one env var, not a
rewrite.

Why not simply require it always: refusing every unauthenticated tasking would
make the deployed demo unusable, and pretending an asserted department is an
authenticated one would be exactly the kind of quiet overclaim this project
exists to avoid. Naming the difference on every record is the honest third
option.
"""

from __future__ import annotations

import logging
import os
from typing import Optional

from agent import catalog

log = logging.getLogger("annaconda.principal")

REQUIRE_AUTH_ENV = "VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL"
ROSTER_ENV = "VIGIA_DEPARTMENT_ROSTER"
AUDIENCE_ENV = "VIGIA_EXPECTED_AUDIENCE"


class UnauthenticatedPrincipalError(PermissionError):
    """An asserted department was refused because this deployment requires a
    verified identity."""


DEFAULT_DEPARTMENT_ENV = "VIGIA_DEFAULT_DEPARTMENT"

# What an unauthenticated caller that names no department is treated as. The
# deployed demo has no identity provider, so this is the posture that keeps it
# usable — and it was, accidentally, the most privileged department this
# deployment publishes: incident-response is cleared to task every agent in the
# catalog (red-team A-5). That may still be the right demo setting, but it has
# to be a stated posture rather than whichever constant happened to be in scope
# at the call site, so it is named here, overridable, reported on /health, and
# refused outright when it is not a published department.
DEFAULT_DEPARTMENT = "incident-response"


def default_department() -> Optional[str]:
    """The department an unauthenticated caller is treated as, or None when the
    deployment's configured default is not a published department — in which
    case an unauthenticated tasking is refused rather than quietly promoted."""
    configured = os.environ.get(DEFAULT_DEPARTMENT_ENV, "").strip().lower()
    candidate = configured or DEFAULT_DEPARTMENT
    if candidate not in catalog.DEPARTMENTS:
        if configured:
            log.warning("%s names unknown department %r — unauthenticated "
                        "taskings will be refused", DEFAULT_DEPARTMENT_ENV,
                        configured)
        return None
    return candidate


def require_authenticated() -> bool:
    return os.environ.get(REQUIRE_AUTH_ENV, "").strip().lower() in {"1", "true", "yes"}


def _roster() -> dict:
    """identity -> department, from ``VIGIA_DEPARTMENT_ROSTER``.

    Two kinds of entry, comma-separated, each ending in ``:department``:

    - ``someone@example.com:forensics`` — a verified email. Honoured only when
      the token proves the email (see ``verify_identity``).
    - ``https://idp.example.org/realms/dfir|<sub>:incident-response`` — an
      issuer and its subject. ``sub`` is stable and unique per issuer, so this
      survives an email being reassigned.

    The department is taken after the *last* colon, because an issuer URL has
    one of its own. Kept in the environment rather than in code so a
    deployment's roster is not a source change — and so this repo carries no
    real identities.
    """
    raw = os.environ.get(ROSTER_ENV, "").strip()
    roster = {}
    for pair in raw.split(","):
        if not pair.strip():
            continue
        ident, _, dept = pair.rpartition(":")
        ident, dept = ident.strip(), dept.strip().lower()
        # Emails compare case-insensitively; an issuer|sub key is exact.
        if "|" not in ident:
            ident = ident.lower()
        if ident and dept in catalog.DEPARTMENTS:
            roster[ident] = dept
        elif ident:
            log.warning("roster entry for %s names unknown department %r — ignored",
                        ident, dept)
    return roster


def verify_identity_token(token: str) -> Optional[str]:
    """Verify a Google identity token and return its subject email.

    Returns None when the token cannot be verified for any reason — expired,
    wrong audience, unreachable certificates. A token we could not check is
    treated exactly like no token at all: it never upgrades a principal to
    authenticated.
    """
    if not token:
        return None

    # Without an expected audience there is no audience check at all: google-auth
    # verifies 'aud' only when one is supplied, so a correctly signed token
    # minted for a COMPLETELY DIFFERENT service would verify here and, if its
    # subject happens to be rostered, authenticate as that person. That is the
    # confused-deputy case audience verification exists to prevent. A token we
    # cannot fully check is treated exactly like no token at all — the rule this
    # module already states — so an unconfigured audience means unauthenticated,
    # not "authenticated without that check".
    audience = os.environ.get("VIGIA_EXPECTED_AUDIENCE", "").strip()
    if not audience:
        log.warning(
            "%s is not set, so an identity token's audience cannot be verified "
            "— refusing to treat the principal as authenticated. Set it to this "
            "service's URL to accept identity tokens.", AUDIENCE_ENV)
        return None

    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token as google_id_token

        claims = google_id_token.verify_oauth2_token(
            token, google_requests.Request(), audience)
    except Exception as exc:  # noqa: BLE001 — any failure is a failure to verify
        log.warning("identity token could not be verified (%s) — treating the "
                    "principal as asserted", exc)
        return None
    email = claims.get("email")
    if not isinstance(email, str) or not email.strip() or claims.get("email_verified") is not True:
        return None
    return email.lower()


GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")


def verify_identity(token: str) -> Optional[dict]:
    """Verify an identity token from any trusted issuer.

    Returns ``{"email": str|None, "iss": str|None, "sub": str|None}`` or None.
    ``email`` is set only when the issuer *proves* it:

    - a token whose ``iss`` is one of ``VIGIA_OIDC_ISSUERS`` is verified by
      agent/oidc.py, and its email counts only with an explicit
      ``email_verified: true`` — many issuers omit the claim, and some let the
      user choose the address;
    - Google issuers and opaque tokens go through the Google verifier.
      A token naming a different, unconfigured issuer is refused locally.
    """
    from agent import oidc
    issuer = oidc.unverified_issuer(token)
    if issuer and issuer in oidc.configured_issuers():
        claims = oidc.verify(token)
        if not claims:
            return None
        email = claims.get("email")
        verified = claims.get("email_verified") is True and isinstance(email, str)
        return {"email": email.lower() if verified else None,
                "iss": claims.get("iss"), "sub": claims.get("sub")}
    if issuer is not None and issuer not in GOOGLE_ISSUERS:
        return None
    email = verify_identity_token(token)
    if not email:
        return None
    return {"email": email, "iss": "https://accounts.google.com", "sub": None}


def _roster_department(identity: dict) -> Optional[str]:
    """issuer|sub first (stable), then a proven email."""
    roster = _roster()
    if identity.get("iss") and identity.get("sub"):
        department = roster.get(f"{identity['iss']}|{identity['sub']}")
        if department:
            return department
    if identity.get("email"):
        return roster.get(identity["email"])
    return None


def _identity_label(identity: dict) -> str:
    if identity.get("email"):
        return identity["email"]
    return f"{identity.get('iss')}|{identity.get('sub')}"


def resolve(*, authorization_header: Optional[str] = None,
            claimed_department: Optional[str] = None,
            default_department: Optional[str] = None) -> dict:
    """Resolve the principal for one tasking.

    A verified identity in the deployment's roster wins over anything the
    request claims — a caller cannot present a SOC token and ask to run as
    forensics. With no verified identity, the claimed department is used and
    the principal is marked ``asserted``.
    """
    token = ""
    if authorization_header and authorization_header.lower().startswith("bearer "):
        token = authorization_header.split(" ", 1)[1].strip()

    identity = verify_identity(token) if token else None
    if identity:
        email = _identity_label(identity)
        department = _roster_department(identity)
        if department:
            return {"department": department, "identity": email,
                    "issuer": identity.get("iss"), "subject": identity.get("sub"),
                    "authenticated": True, "how": "verified identity token"}
        # A real, verified identity this deployment has not rostered used to be
        # refused outright — while the same caller sending NO header at all was
        # allowed, as whatever department it asked for (red-team A-5). That is
        # an inversion, not a defence: anyone holding such a token simply drops
        # it. Authenticating must never leave a caller worse off than staying
        # anonymous, so this falls through to the asserted path — with the
        # identity we did verify recorded, which is strictly more than an
        # anonymous caller gives us, and with `authenticated` still False,
        # because a department nobody rostered is exactly that.
        log.warning("verified identity %s is not in the department roster — "
                    "treating this tasking as asserted, not refusing it", email)
        return {"department": _claimed(claimed_department, default_department),
                "identity": email, "authenticated": False,
                "how": "verified identity, not in the department roster — "
                       "treated as asserted"}

    return {"department": _claimed(claimed_department, default_department),
            "identity": None, "authenticated": False,
            "how": "asserted in the request, no verified identity"}


def _claimed(claimed: Optional[str], fallback: Optional[str]) -> Optional[str]:
    """The department an unverified request may act as, or None.

    A claimed department was previously lowercased and returned as-is, whatever
    it said. Nothing between here and the catalog rejected it, so an arbitrary
    caller-chosen string travelled into the case's mission journal and was
    SEALED there as the department that ran the cycle (red-team A-5). A claim
    this deployment does not publish is not a department; it resolves to None
    and `enforce` refuses it.
    """
    department = (claimed or "").strip().lower()
    if department:
        if department in catalog.DEPARTMENTS:
            return department
        log.warning("request claimed unknown department %r — refusing rather "
                    "than recording it", claimed)
        return None
    return fallback or None


def enforce(principal: dict) -> dict:
    """Apply the deployment's posture. Returns the principal, or refuses."""
    if not principal.get("department"):
        raise UnauthenticatedPrincipalError(
            f"no department could be resolved for this tasking "
            f"({principal.get('how')})")
    if require_authenticated() and not principal.get("authenticated"):
        raise UnauthenticatedPrincipalError(
            f"this deployment requires a verified identity and the principal is "
            f"{principal.get('how')} — refusing to task the fleet")
    return principal
