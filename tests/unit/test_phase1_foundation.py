"""Phase 1 Foundation automated verification tests for AegisFlow."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aegisflow.api.main import app as fastapi_app
from aegisflow.cli.main import app as cli_app
from aegisflow.config import settings
from aegisflow.database.database import get_db
from aegisflow.database.migrations import init_db
from aegisflow.parsers.normalization import NormalizedFlow


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_aegisflow_phase1.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(engine_override=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = override_get_db
    with TestClient(fastapi_app) as c:
        yield c, test_engine
    fastapi_app.dependency_overrides.clear()
    test_engine.dispose()


def test_all_17_database_tables_created(client):
    _, test_engine = client
    tables = set(inspect(test_engine).get_table_names())
    expected = {
        "roles",
        "users",
        "data_sources",
        "import_jobs",
        "collectors",
        "flows",
        "devices",
        "network_zones",
        "asset_groups",
        "communication_pairs",
        "traffic_baselines",
        "anomalies",
        "network_policies",
        "policy_findings",
        "firewall_proposals",
        "reports",
        "audit_logs",
    }
    assert expected.issubset(tables)


def test_normalized_flow_ipv4_ipv6_and_protocol():
    f4 = NormalizedFlow(
        src_ip="10.20.10.15",
        dst_ip="10.20.30.50",
        src_port=51234,
        dst_port=5432,
        protocol="6",
        bytes_count=48200,
        packets_count=42,
        start_time="2026-12-08T10:00:00Z",
        end_time="2026-12-08T10:00:04Z",
        sampling_rate=10,
    )
    assert f4.protocol == "TCP"
    assert f4.duration_ms == 4000.0
    assert f4.is_sampled is True

    f6 = NormalizedFlow(
        src_ip="2001:0db8:0000:0000:0000:0000:0000:0001",
        dst_ip="2001:db8::2",
        protocol="17",
        bytes_count=512,
        packets_count=2,
        start_time="2026-12-08T10:00:00Z",
        end_time="2026-12-08T10:00:00Z",
    )
    assert f6.src_ip == "2001:db8::1"
    assert f6.protocol == "UDP"


def test_cli_version_and_status():
    runner = CliRunner()
    res_ver = runner.invoke(cli_app, ["version", "--json"])
    assert res_ver.exit_code == 0
    assert json.loads(res_ver.stdout)["version"] == "1.0.0"

    res_status = runner.invoke(cli_app, ["status", "--json"])
    assert res_status.exit_code == 0
    st = json.loads(res_status.stdout)
    assert "total_flows" in st


def test_api_health_auth_overview_and_frontend(client):
    c, _ = client
    h = c.get("/api/health")
    assert h.status_code == 200
    assert h.json()["app"] == "AegisFlow"
    assert h.json()["version"] == "1.0.0"

    login = c.post(
        "/api/auth/login",
        json={"username": settings.DEFAULT_ADMIN_USERNAME, "password": settings.DEFAULT_ADMIN_PASSWORD},
    )
    assert login.status_code == 200
    tok = login.json()["access_token"]

    ov = c.get("/api/dashboard/overview", headers={"Authorization": f"Bearer {tok}"})
    assert ov.status_code == 200
    assert ov.json()["total_flows"] == 0

    ui = c.get("/")
    assert ui.status_code == 200
    assert "AegisFlow" in ui.text
