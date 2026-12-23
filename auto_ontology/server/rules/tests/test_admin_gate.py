# SPDX-FileCopyrightText: Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES.
# All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Rule writes need an admin caller, named by the gateway and not the body."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auto_ontology.server import owners
from auto_ontology.server.identity import (
    INTERNAL_AUTH_SECRET_ENV,
    build_internal_identity_headers,
)
from auto_ontology.server.rules import router as rules_router

_BODY = {"name": "Revenue", "search_term": "revenue", "tags": [{"id": "tag-1"}]}

_WRITES = [
    ("post", "/rules", {"json": _BODY}),
    ("patch", "/rules/r1", {"json": {"name": "New"}}),
    ("delete", "/rules/r1", {}),
]


@pytest.fixture
def role(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.setenv(INTERNAL_AUTH_SECRET_ENV, "rules-test-secret")
    current = ["admin"]
    monkeypatch.setattr(
        owners.postgres_dal, "get_user_role", lambda _user_id: current[0]
    )
    return current


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    def reached(*_args: object, **_kwargs: object) -> None:
        pytest.fail("A refused request must not reach the store")

    for name in ("delete_rule", "update_rule", "create_rule"):
        monkeypatch.setattr(rules_router.rules_dal, name, reached, raising=False)
    app = FastAPI()
    app.include_router(rules_router.router)
    return TestClient(app)


@pytest.mark.parametrize(("method", "path", "kwargs"), _WRITES)
def test_a_write_naming_nobody_is_401(
    client: TestClient, role: list[str], method: str, path: str, kwargs: dict
) -> None:
    assert getattr(client, method)(path, **kwargs).status_code == 401


@pytest.mark.parametrize(("method", "path", "kwargs"), _WRITES)
def test_a_viewer_write_is_403(
    client: TestClient, role: list[str], method: str, path: str, kwargs: dict
) -> None:
    role[0] = "viewer"
    response = getattr(client, method)(
        path, headers=build_internal_identity_headers("viewer-1"), **kwargs
    )
    assert response.status_code == 403


def test_an_admin_may_delete(
    client: TestClient, role: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rules_router.rules_dal, "delete_rule", lambda *_a, **_k: True)
    response = client.delete(
        "/rules/r1", headers=build_internal_identity_headers("admin-1")
    )
    assert response.status_code == 200
