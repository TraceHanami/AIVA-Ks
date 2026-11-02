"""
Unit tests for Policy Engine and OS Containment Executor (Module 9 & Module 15).
"""
import os
import json
import tempfile
import pytest

from chronos.response.policy_engine import (
    ActionType,
    PolicyEngine,
    ResponseAction,
    ResponseMode,
)
from chronos.response.executor import ResponseExecutor
from chronos.response.executor import (
    ProcessIdentityChangedError,
    ProtectedProcessError,
    ResponseRateLimitError,
)
from chronos.response.audit import append_audit_record, verify_audit_chain
from chronos.response.process_identity import is_protected_identity


@pytest.fixture
def executor():
    return ResponseExecutor()


def test_response_policy_evaluates_remedial_actions():
    engine = PolicyEngine()
    target = {"pid": 4260, "path": "/tmp/malware"}
    actions = engine.evaluate(technique_matches=[], overall_risk=0.85, target=target)
    
    assert len(actions) > 0
    action_types = {a.action_type for a in actions}
    assert ActionType.ALERT_ONLY in action_types or ActionType.ISOLATE_PROCESS in action_types


def test_response_policy_safety_invariant():
    """Destructive actions must default to RECOMMEND / awaiting approval."""
    engine = PolicyEngine()
    target = {"pid": 4260}
    actions = engine.evaluate(technique_matches=[], overall_risk=0.95, target=target)

    destructive = {
        ActionType.ISOLATE_PROCESS,
        ActionType.ISOLATE_NETWORK,
        ActionType.QUARANTINE_FILE,
    }
    for action in actions:
        if action.action_type in destructive and action.status != "unsupported":
            assert action.mode == ResponseMode.RECOMMEND
            assert action.status == "awaiting_approval"
        if action.action_type in {ActionType.ISOLATE_NETWORK, ActionType.MEMORY_SNAPSHOT}:
            assert action.status == "unsupported"


def test_executor_quarantines_file(executor):
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(b"malicious_payload_binary")
        target_path = f.name

    executor = ResponseExecutor(dry_run=False)
    try:
        action = ResponseAction(
            response_id="act-unit-01",
            action_type=ActionType.QUARANTINE_FILE,
            target={"path": target_path},
            triggered_by="unit_test",
            mode=ResponseMode.RECOMMEND,
            status="awaiting_approval",
        )
        executed = executor.approve_and_execute(action, approved_by="unit_tester")
        assert executed.status == "executed"
        assert not os.path.exists(target_path)
        rollback = executor.rollback(action)
        assert rollback["success"] is True
        assert os.path.exists(target_path)
    finally:
        if os.path.exists(target_path):
            os.remove(target_path)


def test_executor_rejects_unapproved_destructive_action(executor):
    action = ResponseAction(
        response_id="act-unit-02",
        action_type=ActionType.ISOLATE_PROCESS,
        target={"pid": 9999},
        triggered_by="unit_test",
        mode=ResponseMode.RECOMMEND,
        status="awaiting_approval",
    )
    with pytest.raises(RuntimeError, match="requires analyst approval"):
        executor.execute(action)


def test_dry_run_is_default_and_does_not_move_file(tmp_path):
    target = tmp_path / "payload.bin"
    target.write_bytes(b"sample")
    action = ResponseAction(
        response_id="dry-run-file",
        action_type=ActionType.QUARANTINE_FILE,
        target={"path": str(target)},
        triggered_by="test",
        mode=ResponseMode.RECOMMEND,
        status="awaiting_approval",
    )

    executor = ResponseExecutor()
    result = executor.approve_and_execute(action, "tester")

    assert result.status == "simulated"
    assert target.is_file()
    assert executor.rollback(action)["success"] is False


@pytest.mark.parametrize("pid", [1, os.getpid()])
def test_protected_processes_are_never_actioned(pid, monkeypatch):
    def forbidden_kill(*_args):
        raise AssertionError("protected PID reached os.kill")

    monkeypatch.setattr("chronos.response.executor.os.kill", forbidden_kill)
    action = ResponseAction(
        response_id=f"protected-{pid}",
        action_type=ActionType.ISOLATE_PROCESS,
        target={"pid": pid},
        triggered_by="test",
        mode=ResponseMode.RECOMMEND,
        status="awaiting_approval",
    )
    with pytest.raises(ProtectedProcessError):
        ResponseExecutor(dry_run=False).approve_and_execute(action, "tester")


def test_protection_uses_executable_owner_and_parent_not_comm_name():
    spoofed_sshd = {"pid": 23456, "start_time": 1.0, "exe": "/tmp/sshd", "uid": 1000, "ppid": 1}
    real_sshd = {"pid": 23457, "start_time": 1.0, "exe": "/usr/sbin/sshd", "uid": 0, "ppid": 1}
    assert not is_protected_identity(spoofed_sshd)
    assert is_protected_identity(real_sshd)


def test_process_identity_change_aborts_before_execution(monkeypatch):
    expected = {"pid": 23456, "start_time": 1.0, "exe": "/usr/bin/worker", "uid": 1000, "ppid": 2}
    changed = {**expected, "start_time": 2.0, "exe": "/tmp/replacement"}
    monkeypatch.setattr("chronos.response.executor.capture_process_identity", lambda _pid: changed)
    action = ResponseAction(
        "changed-target", ActionType.ISOLATE_PROCESS,
        {"pid": 23456, "process_identity": expected}, "test",
        ResponseMode.RECOMMEND, status="awaiting_approval",
    )
    with pytest.raises(ProcessIdentityChangedError):
        ResponseExecutor(dry_run=True).approve_and_execute(action, "tester")


def test_process_identity_is_revalidated_immediately_before_signal(monkeypatch, tmp_path):
    original = {"pid": 23456, "start_time": 1.0, "exe": "/usr/bin/worker", "uid": 1000, "ppid": 2}
    changed = {**original, "exe": "/tmp/replacement"}
    snapshots = iter((original, changed))
    signals = []
    api_identity = {"pid": os.getpid(), "start_time": 1.0, "exe": "/usr/bin/api", "uid": 1000, "ppid": 1}
    identity_file = tmp_path / "api.identity.json"
    identity_file.write_text(json.dumps(api_identity), encoding="utf-8")
    monkeypatch.setenv("AIVA_API_IDENTITY_FILE", str(identity_file))
    monkeypatch.setattr(
        "chronos.response.executor.capture_process_identity",
        lambda pid: api_identity if pid == os.getpid() else next(snapshots),
    )
    monkeypatch.setattr("chronos.response.executor.os.pidfd_open", lambda _pid, _flags: 901)
    monkeypatch.setattr("chronos.response.executor.os.close", lambda _fd: None)
    monkeypatch.setattr("chronos.response.executor.signal.pidfd_send_signal", lambda *_args: signals.append(True))
    action = ResponseAction(
        "late-change", ActionType.ISOLATE_PROCESS,
        {"pid": 23456, "process_identity": original}, "test",
        ResponseMode.RECOMMEND, status="awaiting_approval",
    )

    with pytest.raises(ProcessIdentityChangedError, match="immediately before execution"):
        ResponseExecutor(dry_run=False).approve_and_execute(action, "tester")
    assert signals == []


def test_response_execution_is_rate_limited():
    executor = ResponseExecutor(dry_run=True, max_actions_per_minute=1)
    first = ResponseAction("one", ActionType.ALERT_ONLY, {}, "test", ResponseMode.AUTO)
    second = ResponseAction("two", ActionType.ALERT_ONLY, {}, "test", ResponseMode.AUTO)

    assert executor.execute(first).status == "simulated"
    with pytest.raises(ResponseRateLimitError):
        executor.execute(second)


def test_audit_hash_chain_detects_tampering():
    records = []
    append_audit_record(records, {"actor": "analyst", "status": "APPROVED"})
    append_audit_record(records, {"actor": "analyst", "status": "SIMULATED"})
    assert verify_audit_chain(records)
    records[0]["status"] = "FAILED"
    assert not verify_audit_chain(records)
