"""
End-to-end API test suite for CHRONOS FastAPI application.
"""
import asyncio
import json
import os
import uuid

import pytest

os.environ["AIVA_COLLECTOR_ENABLED"] = "false"
os.environ["AIVA_JWT_SECRET"] = "e2e-only-secret-with-at-least-thirty-two-bytes"

import httpx

from chronos.api.app import create_app
from chronos.config.settings import Settings
from chronos.api.security import issue_access_token
from chronos.api.state import manager

app = create_app(Settings.from_env({
    "CHRONOS_ENV": "test",
    "AIVA_COLLECTOR_ENABLED": "false",
    "AIVA_CORS_ORIGINS": "http://localhost:5173",
}))

def request(method, path, *, authenticated=True, role="admin", username="e2e_admin", **kwargs):
    headers = dict(kwargs.pop("headers", {}))
    if authenticated:
        headers["Authorization"] = f"Bearer {issue_access_token(username, role)}"
    if headers:
        kwargs["headers"] = headers
    async def send():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                return await client.request(method, path, **kwargs)
    return asyncio.run(send())


def test_api_health_endpoint():
    response = request("GET", "/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"


def test_authentication_and_role_access():
    assert request("GET", "/api/health", authenticated=False).status_code == 401
    denied = request(
        "POST", "/api/events/ingest", role="read_only", username="reader",
        json={"event_type": "execve", "pid": 1, "comm": "init"},
    )
    assert denied.status_code == 403
    allowed = request("GET", "/api/health", role="read_only", username="reader")
    assert allowed.status_code == 200


def test_logout_revokes_access_token():
    token = issue_access_token("logout-user", "analyst")
    headers = {"Authorization": f"Bearer {token}"}
    logged_out = request("POST", "/api/auth/logout", authenticated=False, headers=headers)
    assert logged_out.status_code == 204
    after = request("GET", "/api/health", authenticated=False, headers=headers)
    assert after.status_code == 401


def test_jwt_key_id_rotation_accepts_configured_old_key(monkeypatch):
    from chronos.api.security import decode_access_token

    monkeypatch.setenv("AIVA_JWT_SECRET", "rotation-old-secret-with-at-least-32-bytes")
    monkeypatch.setenv("AIVA_JWT_KEY_ID", "key-v1")
    old_token = issue_access_token("rotation-user", "analyst")
    monkeypatch.setenv("AIVA_JWT_SECRET", "rotation-new-secret-with-at-least-32-bytes")
    monkeypatch.setenv("AIVA_JWT_KEY_ID", "key-v2")
    monkeypatch.setenv("AIVA_JWT_OLD_KEY_ID", "key-v1")
    monkeypatch.setenv("AIVA_JWT_OLD_SECRET", "rotation-old-secret-with-at-least-32-bytes")
    assert decode_access_token(old_token).username == "rotation-user"
    monkeypatch.delenv("AIVA_JWT_OLD_SECRET")
    monkeypatch.delenv("AIVA_JWT_OLD_KEY_ID")
    with pytest.raises(Exception):
        decode_access_token(old_token)


def test_websocket_ticket_endpoint_is_authenticated_and_origin_bound():
    issued = request("POST", "/api/auth/ws-ticket", role="read_only", username="ws_reader",
                    headers={"Origin": "http://localhost:5173"})
    assert issued.status_code == 200
    ticket = issued.json()["ticket"]
    from chronos.api.tickets import ticket_registry

    assert ticket_registry.consume(ticket, "http://evil.example") is None
    assert ticket_registry.consume(ticket, "http://localhost:5173") is not None
    assert ticket_registry.consume(ticket, "http://localhost:5173") is None


def test_websocket_ticket_expiry_is_enforced():
    from chronos.api.tickets import TicketRegistry

    registry = TicketRegistry()
    ticket = registry.issue("reader", "read_only", "http://localhost:5173", ttl=1)
    assert registry.consume(ticket, "http://localhost:5173", now=10**12) is None


def test_auth_login_uses_argon2_users_and_rate_limits(monkeypatch):
    from argon2 import PasswordHasher

    monkeypatch.setenv("AIVA_AUTH_USERS_JSON", json.dumps([{
        "username": "login_analyst",
        "password_hash": PasswordHasher().hash("correct horse battery staple"),
        "role": "analyst",
    }]))
    success = request(
        "POST", "/api/auth/login", authenticated=False,
        json={"username": "login_analyst", "password": "correct horse battery staple"},
    )
    assert success.status_code == 200
    assert success.json()["role"] == "analyst"
    invalid = request("POST", "/api/auth/login", authenticated=False,
                      json={"username": "login_analyst", "password": "wrong"})
    assert invalid.status_code == 401
    throttled = None
    for _ in range(5):
        throttled = request("POST", "/api/auth/login", authenticated=False,
                            json={"username": "nobody", "password": "wrong"})
    assert throttled.status_code == 429


def test_non_development_requires_jwt_secret_and_auth_users(monkeypatch):
    from chronos.api.security import validate_security_config

    monkeypatch.setenv("CHRONOS_ENV", "production")
    monkeypatch.delenv("AIVA_JWT_SECRET", raising=False)
    monkeypatch.setenv("AIVA_AUTH_USERS_JSON", "[]")
    with pytest.raises(RuntimeError, match="AIVA_JWT_SECRET"):
        validate_security_config()
    monkeypatch.setenv("AIVA_JWT_SECRET", "production-secret-value-at-least-32-bytes")
    with pytest.raises(RuntimeError, match="AIVA_AUTH_USERS_JSON"):
        validate_security_config()
    monkeypatch.setenv("AIVA_AUTH_USERS_JSON", "[]")
    monkeypatch.setenv("AIVA_CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="explicit origins"):
        validate_security_config()


def test_api_dashboard_summary_endpoint():
    response = request("GET", "/api/dashboard/summary")
    assert response.status_code == 200
    data = response.json()
    assert "host_id" in data
    assert "overall_risk" in data
    assert "threat_heatmap" in data


def test_api_cases_list_and_create():
    # List cases
    res = request("GET", "/api/cases")
    assert res.status_code == 200
    body = res.json()
    assert "cases" in body
    assert isinstance(body["cases"], list)

    # Create case
    new_case_payload = {
        "title": "E2E Test Threat Event",
        "host_id": "test-srv-01",
        "severity": "CRITICAL",
        "assigned_to": "soc_lead",
        "evidence_event_ids": [101, 102],
        "mitre_technique_ids": ["T1055"],
    }
    res_create = request("POST", "/api/cases", json=new_case_payload)
    assert res_create.status_code == 200
    created = res_create.json()
    assert created["status"] == "created"
    assert created["case"]["title"] == "E2E Test Threat Event"


def test_api_threat_intel_lookup():
    res = request("GET", "/api/threat_intel/lookup", params={"query": "185.220.101.5"})
    assert res.status_code == 200
    data = res.json()
    assert data["hit"] is True
    assert data["indicator"]["threat_actor"] == "APT29 (Cozy Bear)"


def test_api_actions_approval():
    state = manager.get_state("test")
    action_id = f"approve-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "test-quarantine",
        "action_type": "quarantine_file", "target": {"path": "/tmp/not-used"},
        "mode": "recommend", "supported": True,
        "requires_approval": True, "status": "pending_approval",
    })
    res_approve = request(
        "POST", f"/api/actions/{action_id}/approve", role="analyst", username="lead_analyst",
        json={}, params={"host": "test"},
    )
    assert res_approve.status_code == 200
    result = res_approve.json()
    assert result["status"] == "approved"
    assert result["action"]["status"] == "approved"
    assert result["action"]["approved_by"] == "lead_analyst"
    audit = request("GET", "/api/actions/audit", params={"host": "test"}).json()["audit_log"]
    assert audit[-1]["status"] == "APPROVED"
    assert audit[-1]["actor"] == "lead_analyst"
    assert request("GET", "/api/actions/audit", params={"host": "test"}).json()["integrity_valid"] is True

    body_identity_attempt = request(
        "POST", f"/api/actions/{action_id}/approve", role="analyst", username="attacker",
        json={"approver": "admin"}, params={"host": "test"},
    )
    assert body_identity_attempt.status_code == 422


def test_read_only_principal_cannot_approve_actions():
    state = manager.get_state("live")
    action_id = f"readonly-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "read-only-guard",
        "action_type": "quarantine_file", "target": {"path": "/tmp/not-used"},
        "mode": "recommend", "supported": True,
        "requires_approval": True, "status": "pending_approval",
    })
    response = request(
        "POST", f"/api/actions/{action_id}/approve", role="read_only",
        username="observer", json={},
    )
    assert response.status_code == 403
    assert next(action for action in state.pending_actions if action["action_id"] == action_id)["status"] == "pending_approval"


def test_api_actions_can_be_rejected_and_audited():
    state = manager.get_state("live")
    action_id = f"reject-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "unit-test",
        "action_type": "isolate_process", "target": {"pid": 987654},
        "mode": "recommend", "requires_approval": True,
        "status": "pending_approval",
    })
    response = request(
        "POST", f"/api/actions/{action_id}/reject",
        json={}, params={"host": "live"},
    )
    assert response.status_code == 200
    assert response.json()["action"]["status"] == "rejected"
    assert response.json()["action"]["rejected_by"] == "e2e_admin"
    assert response.json()["action"]["rejected_at"]
    audit = request("GET", "/api/actions/audit").json()["audit_log"]
    assert audit[-1]["actor"] == "e2e_admin"
    assert audit[-1]["status"] == "REJECTED"


def test_unsupported_policy_action_is_not_executable():
    state = manager.get_state("test")
    action = next((item for item in state.pending_actions if item["status"] == "unsupported"), None)
    assert action is not None
    response = request(
        "POST", f"/api/actions/{action['action_id']}/approve", role="analyst",
        username="unsupported_reviewer", json={}, params={"host": "test"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "unsupported"
    assert response.json()["action"]["supported"] is False
    audit = request("GET", "/api/actions/audit", params={"host": "test"}).json()
    assert audit["audit_log"][-1]["status"] == "UNSUPPORTED"
    assert audit["integrity_valid"] is True


def test_api_approval_queues_process_action_without_executing_in_web_process():
    state = manager.get_state("live")
    action_id = f"identity-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "identity-test",
        "action_type": "isolate_process",
        "target": {"pid": 987654321, "process_identity": {
            "pid": 987654321, "start_time": 1.0, "exe": "/usr/bin/worker",
            "uid": 1000, "ppid": 1,
        }},
        "mode": "recommend", "supported": True, "requires_approval": True,
        "status": "pending_approval",
    })
    response = request(
        "POST", f"/api/actions/{action_id}/approve", role="analyst",
        username="identity_analyst", json={},
    )
    assert response.status_code == 200
    assert response.json()["action"]["status"] == "approved"
    audit = request("GET", "/api/actions/audit").json()
    assert audit["audit_log"][-1]["status"] == "APPROVED"
    assert audit["integrity_valid"] is True


def test_web_api_will_not_execute_or_rollback_without_separate_executor(tmp_path):
    source = tmp_path / "quarantine-test.bin"
    source.write_bytes(b"sample")
    state = manager.get_state("live")
    action_id = f"rollback-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "rollback-test",
        "action_type": "quarantine_file", "target": {"path": str(source)},
        "mode": "recommend", "supported": True, "requires_approval": True,
        "status": "pending_approval",
    })
    approved = request(
        "POST", f"/api/actions/{action_id}/approve", role="analyst",
        username="rollback_analyst", json={},
    )
    assert approved.status_code == 200
    assert approved.json()["action"]["status"] == "approved"
    assert source.exists()

    rolled_back = request(
        "POST", f"/api/actions/{action_id}/rollback", role="analyst",
        username="rollback_analyst",
    )
    assert rolled_back.status_code == 409
    assert source.read_bytes() == b"sample"
    audit = request("GET", "/api/actions/audit").json()
    assert audit["audit_log"][-1]["status"] == "APPROVED"
    assert audit["integrity_valid"] is True


def test_approval_endpoint_is_rate_limited():
    from chronos.api.security import request_limiter

    request_limiter._attempts.clear()
    state = manager.get_state("live")
    action_id = f"throttle-{uuid.uuid4()}"
    state.pending_actions.append({
        "action_id": action_id, "policy_name": "rate-test",
        "action_type": "quarantine_file", "target": {}, "mode": "recommend",
        "supported": True, "requires_approval": True, "status": "pending_approval",
    })
    responses = [request(
        "POST", f"/api/actions/{action_id}/reject", role="analyst",
        username="rate_limit_analyst", json={},
    ) for _ in range(11)]
    assert responses[0].status_code == 200
    assert all(response.status_code == 409 for response in responses[1:10])
    assert responses[10].status_code == 429


def test_api_preserves_attacker_controlled_command_line_as_data():
    payload = '<script>alert("xss")</script>'
    request("POST", "/api/events/ingest", json={
        "event_type": "execve", "pid": 998877, "comm": payload,
        "target_path": payload,
    })
    data = request("GET", "/api/dashboard/summary").json()
    command = next(event["comm"] for event in data["timeline_events"] if event["pid"] == 998877)
    assert command == payload
