"""Optional pytest plugin for local service checks without a cloud account.

Run from the repository root with python -m pytest -p scripts.pytest_offline.
The loopback provider fixture still uses real HTTP. This guard covers this
Python process, not native libraries or subprocesses. It is not a sandbox.
"""
import os
import socket
import sys
from unittest.mock import patch

from google.auth.exceptions import DefaultCredentialsError


def _local_only(event, args):
    local = ("localhost", "127.0.0.1", "::1")
    if event == "socket.getaddrinfo" and args[0] not in (*local, None):
        raise socket.gaierror("external DNS disabled for offline tests")
    if event in ("socket.connect", "socket.sendto"):
        if args[0].family in (socket.AF_INET, socket.AF_INET6) and args[1][0] not in local:
            raise OSError("external network disabled for offline tests")


def pytest_configure(config):
    sys.addaudithook(_local_only)
    for name in ("GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS",
                 "GEMINI_API_KEY", "GOOGLE_API_KEY", "SECOPS_PUBSUB_TOPIC",
                 "GOOGLE_GENAI_USE_VERTEXAI", "ANNACONDA_LLM_PROVIDER",
                 "ANNACONDA_LLM_BASE_URL", "ANNACONDA_LLM_API_KEY",
                 "VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL", "VIGIA_DEMO_ONLY",
                 "VIGIA_DEFAULT_DEPARTMENT", "VIGIA_EXPECTED_AUDIENCE",
                 "VIGIA_DEPARTMENT_ROSTER", "VIGIA_OIDC_ISSUERS", "VIGIA_OIDC_JWKS_FILES"):
        os.environ.pop(name, None)
    os.environ["VIGIA_CASE_BACKEND"] = "memory"
    for stub in (
        patch("service.tracing.setup_tracing", return_value="disabled"),
        patch("google.auth.default", side_effect=DefaultCredentialsError("offline")),
        patch("google.oauth2.id_token.verify_oauth2_token", side_effect=ValueError("offline")),
    ):
        stub.start()
        config.add_cleanup(stub.stop)
