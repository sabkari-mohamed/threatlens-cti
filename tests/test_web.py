"""Offline tests for the Flask web app (key-gated sources skip; no network)."""

import pytest

from web.app import create_app

# Sources that need a key — with none configured they skip instantly (no network).
OFFLINE_MODULES = ["virustotal", "abuseipdb", "otx"]


@pytest.fixture()
def client():
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def test_index_renders(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"ThreatLens" in resp.data and b'name="iocs"' in resp.data


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_api_scan_returns_aggregated(client):
    resp = client.post("/api/scan", json={
        "iocs": ["8.8.8.8", "example.com", "malware-c2.xyz"],
        "modules": OFFLINE_MODULES})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total_iocs"] == 3
    assert {"malicious", "suspicious", "clean", "iocs"} <= set(data)


def test_api_scan_requires_iocs(client):
    assert client.post("/api/scan", json={}).status_code == 400


def test_scan_form_redirects_to_results(client):
    resp = client.post("/scan", data={
        "iocs": "8.8.8.8\nexample.com",
        "modules": OFFLINE_MODULES, "workers": "4"})
    assert resp.status_code == 302
    assert resp.headers["Location"].startswith("/results/")

    results = client.get(resp.headers["Location"])
    assert results.status_code == 200
    assert b"Scan results" in results.data
    assert b"<iframe" in results.data


def test_scan_empty_input_is_400(client):
    assert client.post("/scan", data={"iocs": ""}).status_code == 400


def test_unknown_run_id_404(client):
    assert client.get("/results/does-not-exist").status_code == 404


def test_path_traversal_blocked(client):
    assert client.get("/report/..%2f..%2fconfig/config.example.ini").status_code in (400, 404)
