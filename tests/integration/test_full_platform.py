"""Full end-to-end integration tests across API, CLI, analytics, topology, intelligence, and reporting."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aegisflow.api.main import app as fastapi_app
from aegisflow.config import settings
from aegisflow.database.database import get_db
from aegisflow.database.migrations import init_db


@pytest.fixture()
def auth_client(tmp_path: Path):
    db_file = tmp_path / "test_aegisflow_full.db"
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
        login = c.post(
            "/api/auth/login",
            json={"username": settings.DEFAULT_ADMIN_USERNAME, "password": settings.DEFAULT_ADMIN_PASSWORD},
        )
        assert login.status_code == 200
        tok = login.json()["access_token"]
        yield c, {"Authorization": f"Bearer {tok}"}
    fastapi_app.dependency_overrides.clear()
    test_engine.dispose()


def test_end_to_end_pipeline_api(auth_client):
    c, headers = auth_client

    # 1. Load sample dataset in demo mode
    res = c.post("/api/flows/load-sample?demo=true", headers=headers)
    assert res.status_code == 200
    body = res.json()
    assert body["ingest"]["records_imported"] > 0

    # 2. Analytics & Communication Matrix
    summary = c.get("/api/analytics/summary?demo=true", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["summary"]["total_flows"] > 0

    matrix = c.get("/api/analytics/pairs?demo=true", headers=headers)
    assert matrix.status_code == 200
    assert matrix.json()["total_pairs"] > 0

    # 3. Topology (JSON + SVG)
    for mode in ("full", "zone", "subnet", "external", "high_risk", "talkers"):
        topo = c.get(f"/api/analytics/topology?mode={mode}&demo=true", headers=headers)
        assert topo.status_code == 200
        assert topo.json()["mode"] == mode

    svg = c.get("/api/analytics/topology/svg?mode=full&demo=true", headers=headers)
    assert svg.status_code == 200
    assert "<svg" in svg.text

    # 4. Firewall proposals across vendor formats
    for vendor in ("generic", "paloalto", "fortinet", "cisco"):
        fw = c.post(f"/api/policies/firewall-proposals/generate?vendor={vendor}&demo=true", headers=headers)
        assert fw.status_code == 200
        assert fw.json()["proposals_generated"] >= 0

    # 5. Report generation & download (PDF, XLSX, CSV, JSON)
    for fmt in ("pdf", "xlsx", "csv", "json"):
        rep = c.post(
            "/api/reports/generate",
            json={"template": "executive_summary", "format": fmt, "demo": True},
            headers=headers,
        )
        assert rep.status_code == 200
        dl = c.get(f"/api/reports/{rep.json()['id']}/download", headers=headers)
        assert dl.status_code == 200
        assert len(dl.content) > 0

    # 6. Upload custom CSV
    csv_bytes = b"src_ip,dst_ip,src_port,dst_port,protocol,bytes,packets\n10.99.0.1,10.99.0.2,40000,443,TCP,4096,12\n"
    up = c.post(
        "/api/flows/import",
        files={"file": ("custom.csv", csv_bytes, "text/csv")},
        data={"demo": "false"},
        headers=headers,
    )
    assert up.status_code == 200
    assert up.json()["records_imported"] == 1

    # 7. Workspace reset
    rst = c.post("/api/settings/reset", headers=headers)
    assert rst.status_code == 200
    ov_after = c.get("/api/dashboard/overview?demo=false", headers=headers)
    assert ov_after.json()["total_flows"] == 0

    # 8. Live host capture, collector status, and default policies
    pol_def = c.post("/api/policies/load-defaults", headers=headers)
    assert pol_def.status_code == 200
    assert pol_def.json()["imported"] >= 1

    col_st = c.get("/api/settings/collector/status", headers=headers)
    assert col_st.status_code == 200
    assert col_st.json()["running"] is False

    live = c.post("/api/flows/capture-live?sample_seconds=0.3", headers=headers)
    assert live.status_code == 200
    assert live.json()["source"] == "live_capture"
    assert live.json()["records_imported"] >= 0

    # 9. Continuous live monitor start/status/stop
    lm_start = c.post("/api/flows/live-monitor/start", json={"interval_sec": 1.0}, headers=headers)
    assert lm_start.status_code == 200
    assert lm_start.json()["running"] is True
    try:
        lm_status = c.get("/api/flows/live-monitor/status", headers=headers)
        assert lm_status.status_code == 200
        assert lm_status.json()["running"] is True
    finally:
        lm_stop = c.post("/api/flows/live-monitor/stop", headers=headers)
        assert lm_stop.status_code == 200
        assert lm_stop.json()["running"] is False

    # 10. Destination probe & history
    pr = c.post("/api/flows/probe", json={"target": "127.0.0.1", "ports": [80], "record_flow": True}, headers=headers)
    assert pr.status_code == 200
    assert pr.json()["resolved_ip"] == "127.0.0.1"
    assert pr.json()["recorded_flows"] == 1

    hist = c.get("/api/flows/probe/history", headers=headers)
    assert hist.status_code == 200
    assert len(hist.json()) >= 1

    # 11. Local network interfaces & PingPlotter status/start/stop
    ifaces = c.get("/api/flows/local-network/interfaces", headers=headers)
    assert ifaces.status_code == 200
    assert "interfaces" in ifaces.json()
    assert "primary_subnet" in ifaces.json()

    pp_st = c.get("/api/flows/pingplotter/status", headers=headers)
    assert pp_st.status_code == 200
    assert pp_st.json()["running"] is False

    pp_start = c.post("/api/flows/pingplotter/start", json={"target": "127.0.0.1", "interval_sec": 1.0, "max_hops": 2}, headers=headers)
    assert pp_start.status_code == 200
    try:
        assert pp_start.json()["running"] is True
    finally:
        pp_stop = c.post("/api/flows/pingplotter/stop", headers=headers)
        assert pp_stop.status_code == 200
        assert pp_stop.json()["running"] is False
