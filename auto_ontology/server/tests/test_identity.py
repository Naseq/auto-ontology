# SPDX-FileCopyrightText: Copyright (c) 2024-2026, NVIDIA CORPORATION & AFFILIATES.
# All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the HMAC-authenticated Next.js-to-FastAPI identity contract."""

from __future__ import annotations

import pytest
from fastapi import HTTPException, Request

from auto_ontology.server.identity import (
    AUTH_SECRET_ENV,
    INTERNAL_AUTH_SECRET_ENV,
    INTERNAL_USER_HEADER,
    INTERNAL_USER_SIGNATURE_HEADER,
    build_internal_identity_headers,
    resolve_internal_user,
    sign_internal_user,
)

_TEST_SECRET = "test-internal-gateway-secret"


def _request(
    headers: dict[str, str] | list[tuple[str, str]],
    *,
    encoding: str = "latin-1",
) -> Request:
    items = headers.items() if isinstance(headers, dict) else headers
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/chat/completions",
            "headers": [
                (key.lower().encode("ascii"), value.encode(encoding))
                for key, value in items
            ],
        }
    )


@pytest.fixture(autouse=True)
def _clean_secret_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(INTERNAL_AUTH_SECRET_ENV, raising=False)
    monkeypatch.delenv(AUTH_SECRET_ENV, raising=False)


def test_signed_header_resolves_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    headers = build_internal_identity_headers("user-1")

    assert resolve_internal_user(_request(headers), required=True) == "user-1"


def test_auth_secret_fallback_derives_signing_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AUTH_SECRET_ENV, "better-auth-secret-42")
    headers = build_internal_identity_headers("viewer-99")

    assert resolve_internal_user(_request(headers), required=True) == "viewer-99"


def test_empty_internal_secret_falls_back_to_auth_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, "")
    monkeypatch.setenv(AUTH_SECRET_ENV, "better-auth-secret-42")
    headers = build_internal_identity_headers("admin-1")

    assert resolve_internal_user(_request(headers), required=True) == "admin-1"


def test_internal_secret_takes_precedence_over_auth_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AUTH_SECRET_ENV, "better-auth-secret-42")
    auth_only_headers = build_internal_identity_headers("admin-1")

    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(_request(auth_only_headers), required=True)
    assert exc_info.value.status_code == 401

    internal_headers = build_internal_identity_headers("admin-1")
    assert resolve_internal_user(_request(internal_headers), required=True) == "admin-1"


def test_missing_required_identity_is_rejected() -> None:
    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(_request({}), required=True)

    assert exc_info.value.status_code == 401


def test_stateless_request_without_identity_remains_supported() -> None:
    assert resolve_internal_user(_request({}), required=False) is None


@pytest.mark.parametrize("required", [True, False])
def test_missing_signature_header_is_rejected(
    monkeypatch: pytest.MonkeyPatch, required: bool
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request({INTERNAL_USER_HEADER: "admin-1"}), required=required
        )

    assert exc_info.value.status_code == 401


@pytest.mark.parametrize("bad_signature", ["", "   ", "not-a-valid-hmac"])
def test_empty_or_malformed_signature_is_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_signature: str
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "user-1",
                    INTERNAL_USER_SIGNATURE_HEADER: bad_signature,
                }
            ),
            required=True,
        )

    assert exc_info.value.status_code == 401


def test_unconfigured_secret_fails_closed() -> None:
    sig = sign_internal_user("admin-1", key=b"some-other-key")

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "admin-1",
                    INTERNAL_USER_SIGNATURE_HEADER: sig,
                }
            ),
            required=False,
        )

    assert exc_info.value.status_code == 401


def test_whitespace_only_internal_secret_fails_closed_even_with_auth_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AUTH_SECRET_ENV, "better-auth-secret-42")
    auth_headers = build_internal_identity_headers("admin-1")

    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, "   ")
    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(_request(auth_headers), required=True)
    assert exc_info.value.status_code == 401

    whitespace_sig = sign_internal_user("admin-1", key=b"   ")
    with pytest.raises(HTTPException) as exc_info2:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "admin-1",
                    INTERNAL_USER_SIGNATURE_HEADER: whitespace_sig,
                }
            ),
            required=True,
        )
    assert exc_info2.value.status_code == 401


def test_whitespace_only_auth_secret_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AUTH_SECRET_ENV, " \t ")
    sig = sign_internal_user("admin-1", key=b" \t ")

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "admin-1",
                    INTERNAL_USER_SIGNATURE_HEADER: sig,
                }
            ),
            required=True,
        )

    assert exc_info.value.status_code == 401


def test_cross_user_signature_replay_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    viewer_sig = sign_internal_user("viewer-1")

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "admin-1",
                    INTERNAL_USER_SIGNATURE_HEADER: viewer_sig,
                }
            ),
            required=True,
        )

    assert exc_info.value.status_code == 401


def test_case_insensitive_http_headers_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    sig = sign_internal_user("admin-1")
    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/groups",
            "headers": [
                (b"x-auto-ontology-user-id", b"admin-1"),
                (b"x-auto-ontology-user-signature", sig.encode("ascii")),
            ],
        }
    )

    assert resolve_internal_user(req, required=True) == "admin-1"

    # Starlette Headers lookup is case-insensitive even if mixed-case header
    # names are supplied before ASGI normalization.
    mixed = _request(
        {
            "X-Auto-Ontology-User-Id": "admin-1",
            "X-AUTO-ONTOLOGY-USER-SIGNATURE": sig,
        }
    )
    assert resolve_internal_user(mixed, required=True) == "admin-1"


@pytest.mark.parametrize(
    "bad_user_id",
    [
        "",
        "   ",
        " user-1",
        "user-1 ",
        " user-1 ",
        "user-1\n",
        "user-1\r\n",
        "user\x001",
    ],
)
def test_padded_blank_or_control_char_user_id_is_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_user_id: str
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    sig = sign_internal_user("user-1")

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: bad_user_id,
                    INTERNAL_USER_SIGNATURE_HEADER: sig,
                }
            ),
            required=False,
        )

    assert exc_info.value.status_code == 401


def test_non_ascii_user_id_and_signature_handled_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    # Valid latin-1 non-ASCII user id signed with UTF-8 digest verifies cleanly.
    headers = build_internal_identity_headers("user-é")
    assert resolve_internal_user(_request(headers), required=True) == "user-é"

    # Non-ASCII signature must return 401 cleanly (never TypeError).
    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request(
                {
                    INTERNAL_USER_HEADER: "user-1",
                    INTERNAL_USER_SIGNATURE_HEADER: "é" * 64,
                }
            ),
            required=True,
        )
    assert exc_info.value.status_code == 401


def test_padded_or_uppercase_signature_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    sig = sign_internal_user("user-1")

    for variant in (f" {sig}", f"{sig} ", sig.upper()):
        with pytest.raises(HTTPException) as exc_info:
            resolve_internal_user(
                _request(
                    {
                        INTERNAL_USER_HEADER: "user-1",
                        INTERNAL_USER_SIGNATURE_HEADER: variant,
                    }
                ),
                required=True,
            )
        assert exc_info.value.status_code == 401


def test_duplicate_identity_or_signature_headers_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    viewer_sig = sign_internal_user("viewer-1")
    admin_sig = sign_internal_user("admin-1")

    with pytest.raises(HTTPException) as dup_user:
        resolve_internal_user(
            _request(
                [
                    (INTERNAL_USER_HEADER, "viewer-1"),
                    (INTERNAL_USER_HEADER, "admin-1"),
                    (INTERNAL_USER_SIGNATURE_HEADER, viewer_sig),
                ]
            ),
            required=True,
        )
    assert dup_user.value.status_code == 401

    with pytest.raises(HTTPException) as dup_sig:
        resolve_internal_user(
            _request(
                [
                    (INTERNAL_USER_HEADER, "admin-1"),
                    (INTERNAL_USER_SIGNATURE_HEADER, viewer_sig),
                    (INTERNAL_USER_SIGNATURE_HEADER, admin_sig),
                ]
            ),
            required=True,
        )
    assert dup_sig.value.status_code == 401


def test_dangling_signature_without_user_header_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    sig = sign_internal_user("user-1")

    with pytest.raises(HTTPException) as exc_info:
        resolve_internal_user(
            _request({INTERNAL_USER_SIGNATURE_HEADER: sig}), required=False
        )

    assert exc_info.value.status_code == 401


@pytest.mark.parametrize(
    ("env", "user_id", "expected_hex"),
    [
        (
            {INTERNAL_AUTH_SECRET_ENV: "super-secret-key", AUTH_SECRET_ENV: ""},
            "admin-1",
            "v1:1700000000:21dc507332870f038ec212ee09050bbe5e0a556c7b990dd5bc0020d5e0f64743",
        ),
        (
            {
                INTERNAL_AUTH_SECRET_ENV: "super-secret-key",
                AUTH_SECRET_ENV: "other-auth-secret",
            },
            "user:special/123+é",
            "v1:1700000000:c4ffdbc78725ee528bb8019611402e5257dc0b8522d6e641b0284c367465eaaf",
        ),
        (
            {INTERNAL_AUTH_SECRET_ENV: "", AUTH_SECRET_ENV: "better-auth-secret-42"},
            "admin-1",
            "v1:1700000000:bddce5cefcf39dab0acc95cb6ce91b18edcfbed9470d4e03d8e42a82baf8a27d",
        ),
        (
            {AUTH_SECRET_ENV: "better-auth-secret-42"},
            "viewer-99",
            "v1:1700000000:a08f03bafd2e324498e94286c4dbe69c48f654432c45a51de4e5adfbb80e8bab",
        ),
    ],
)
def test_matches_frontend_nodejs_hmac_vectors(
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
    user_id: str,
    expected_hex: str,
) -> None:
    """Pin byte-for-byte parity with Node crypto.createHmac in frontend/lib/internalIdentity.ts."""
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    assert sign_internal_user(user_id, issued_at=1700000000) == expected_hex


@pytest.mark.parametrize("offset", [-301, 31])
def test_expired_or_future_signed_identity_is_rejected(
    monkeypatch: pytest.MonkeyPatch, offset: int
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    monkeypatch.setattr("auto_ontology.server.identity.time.time", lambda: 1700000000)
    headers = {
        INTERNAL_USER_HEADER: "user-1",
        INTERNAL_USER_SIGNATURE_HEADER: sign_internal_user(
            "user-1", issued_at=1700000000 + offset
        ),
    }
    with pytest.raises(HTTPException) as refused:
        resolve_internal_user(_request(headers), required=True)
    assert refused.value.status_code == 401


@pytest.mark.parametrize("offset", [-300, 30])
def test_identity_within_clock_window_is_accepted(
    monkeypatch: pytest.MonkeyPatch, offset: int
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    monkeypatch.setattr("auto_ontology.server.identity.time.time", lambda: 1700000000)
    headers = {
        INTERNAL_USER_HEADER: "user-1",
        INTERNAL_USER_SIGNATURE_HEADER: sign_internal_user(
            "user-1", issued_at=1700000000 + offset
        ),
    }
    assert resolve_internal_user(_request(headers), required=True) == "user-1"


def test_altering_a_signed_timestamp_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, _TEST_SECRET)
    monkeypatch.setattr("auto_ontology.server.identity.time.time", lambda: 1700000000)
    headers = build_internal_identity_headers("user-1")
    headers[INTERNAL_USER_SIGNATURE_HEADER] = headers[
        INTERNAL_USER_SIGNATURE_HEADER
    ].replace(":1700000000:", ":1699999999:")
    with pytest.raises(HTTPException) as refused:
        resolve_internal_user(_request(headers), required=True)
    assert refused.value.status_code == 401


@pytest.mark.parametrize("secret", [" \tsecret\r\n", "\ufeffsecret", "\x1csecret"])
def test_secret_normalization_matches_frontend(
    monkeypatch: pytest.MonkeyPatch, secret: str
) -> None:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, secret)
    assert sign_internal_user("user-1", issued_at=1700000000) == sign_internal_user(
        "user-1", key=secret.strip(" \t\r\n").encode(), issued_at=1700000000
    )
