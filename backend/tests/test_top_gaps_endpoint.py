"""Integration tests for GET /scan/top-gaps and the executive-brief toggle."""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import main


class _Result:
    def __init__(self, data):
        self.data = data


class _Query:
    def __init__(self, rows):
        self._rows = rows

    def select(self, *args):
        return self

    def eq(self, key, value):
        self._rows = [r for r in self._rows if r.get(key) == value]
        return self

    def execute(self):
        return _Result(self._rows)

    def insert(self, payload):
        return _Result([])


class _FakeSupabase:
    def __init__(self, tables):
        self._tables = tables

    def table(self, name):
        return _Query(self._tables.get(name, []))


@pytest.fixture
def tables():
    return {
        "iam_scans": [
            {
                "id": "scan-1",
                "clerk_id": "user_a",
                "selected_compliances": ["SOC2", "DPDP"],
                "summary": {},
            }
        ],
        "compliance_violations": [
            {
                "scan_id": "scan-1",
                "compliance_framework": "SOC2",
                "violation_type": "CC6.1",
                "severity": "critical",
                "resource_id": "arn:aws:iam::1:user/alice",
            }
        ],
        "attack_paths": [],
        "scan_entities": [],
        "scan_reports": [],
    }


@pytest.fixture
def client(monkeypatch, tables):
    monkeypatch.setattr(
        main,
        "get_orchestrator",
        lambda *a, **k: SimpleNamespace(supabase=_FakeSupabase(tables)),
    )
    main.app.dependency_overrides[main.get_clerk_user_id] = lambda: "user_a"
    with TestClient(main.app) as test_client:
        yield test_client
    main.app.dependency_overrides.clear()


def test_top_gaps_requires_auth():
    with TestClient(main.app) as test_client:
        assert test_client.get("/scan/top-gaps/scan-1").status_code == 401


def test_top_gaps_enforces_scan_ownership(client):
    main.app.dependency_overrides[main.get_clerk_user_id] = lambda: "user_b"
    assert client.get("/scan/top-gaps/scan-1").status_code == 403


def test_top_gaps_returns_ranked_payload(client):
    response = client.get("/scan/top-gaps/scan-1")
    assert response.status_code == 200
    payload = response.json()
    assert payload["empty"] is False
    assert len(payload["gaps"]) == 1
    gap = payload["gaps"][0]
    assert gap["framework"] == "SOC2"
    assert gap["owner"] == "Security Engineering"
    assert gap["blast_radius"] == 1
    assert gap["score"] > 0  # isolated critical exposure must not score zero
    assert gap["exposure_inr"] > 0
    assert "Immediate target: alice." in gap["containment"]


def test_top_gaps_empty_state(client, tables):
    tables["compliance_violations"].clear()
    payload = client.get("/scan/top-gaps/scan-1").json()
    assert payload == {
        "gaps": [],
        "empty": True,
        "message": "No control gaps detected for this scan",
    }


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("/scan/download/scan-1/executive", False),
        ("/scan/download/scan-1/executive?include_exec_brief=true", True),
    ],
)
def test_executive_brief_toggle(client, monkeypatch, tmp_path, url, expected):
    captured = {}
    pdf = tmp_path / "brief.pdf"
    pdf.write_bytes(b"%PDF-1.4\n")

    async def stub(scan_id, orchestrator=None, include_exec_brief=False):
        captured["include_exec_brief"] = include_exec_brief
        return str(pdf)

    from collectors import authmap_reporter

    monkeypatch.setattr(authmap_reporter, "generate_executive_brief", stub)
    response = client.get(url)
    assert response.status_code == 200
    assert captured["include_exec_brief"] is expected


def test_executive_template_section_only_with_toggle():
    from jinja2 import Environment

    from collectors.authmap_reporter import EXECUTIVE_TEMPLATE, build_executive_summary
    from collectors.report_utils import humanize_text, short_name, wrap_long_id

    bundle = {
        "scan": {"id": "scan-1", "status": "completed", "scan_name": "Test"},
        "scan_status": "completed",
        "paths": [],
        "violations": [
            {
                "scan_id": "scan-1",
                "compliance_framework": "SOC2",
                "violation_type": "CC6.1",
                "severity": "critical",
                "resource_id": "arn:aws:iam::1:user/alice",
            }
        ],
        "entities": [],
        "index": {},
        "human": {},
        "workload_count": 0,
        "frameworks_in_scope": ["SOC2"],
    }
    env = Environment(autoescape=True)
    env.filters.update(
        money=lambda v: f"{float(v or 0):,.0f}",
        money_compact=lambda v: f"{float(v or 0) / 1_000_000:.1f}M",
        short=short_name,
        wrap=wrap_long_id,
        yn=lambda v: "Yes" if v else "No",
        humanize=humanize_text,
    )
    for flag in (False, True):
        data = build_executive_summary(bundle, include_exec_brief=flag)
        html = env.from_string(EXECUTIVE_TEMPLATE).render(**data)
        n = len(data.get("top_gaps") or [])
        assert ((f"Top {n} control gaps" in html) is flag)
