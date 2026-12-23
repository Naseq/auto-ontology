# SPDX-FileCopyrightText: Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES.
# All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The real ingestion app requires both gateway and ingestion credentials."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from auto_ontology.infra.gateway_auth import gateway_headers
from auto_ontology.ingestion_service import router as router_mod
from auto_ontology.ingestion_service.__main__ import app


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("AUTH_SECRET", "a-long-test-secret")
    monkeypatch.setenv("INGESTION_SERVICE_AUTH_TOKEN", "test-ingestion-secret")
    # No lifespan: the schedulers need a database.
    return TestClient(app)


@pytest.mark.parametrize(
    "credentials",
    ["neither", "gateway-only", "bearer-only", "wrong-gateway", "both"],
)
def test_ingest_requires_both_credentials_before_dispatch(
    monkeypatch: pytest.MonkeyPatch, client: TestClient, credentials: str
) -> None:
    ingest = Mock()
    monkeypatch.setattr(router_mod, "trigger_ingest", ingest)
    headers = {}
    if credentials in {"gateway-only", "both"}:
        headers.update(gateway_headers())
    if credentials in {"bearer-only", "wrong-gateway", "both"}:
        headers["Authorization"] = "Bearer test-ingestion-secret"
    if credentials == "wrong-gateway":
        headers.update({key: "wrong" for key in gateway_headers()})

    response = client.post("/ingest", json={"database": "sales"}, headers=headers)

    if credentials == "both":
        assert response.status_code == 202
        ingest.assert_called_once_with({"database": "sales"})
    else:
        assert response.status_code == 401
        ingest.assert_not_called()


def test_probes_are_open(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    monkeypatch.delenv("INGESTION_SERVICE_AUTH_TOKEN")
    monkeypatch.setattr(router_mod, "check_store", lambda: {"status": "ok"})
    monkeypatch.setattr(router_mod, "check_schema", lambda: {"status": "ok"})
    assert client.get("/health/live").status_code == 200
    assert client.get("/health").status_code == 200
