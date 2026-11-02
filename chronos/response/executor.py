"""Guarded response execution, separate from policy decision logic."""
from __future__ import annotations

from collections import deque
import os
import json
from pathlib import Path
import shutil
import signal
import threading
import time
import uuid

from chronos.config.settings import get_settings
from chronos.response.policy_engine import ActionType, ResponseAction, ResponseMode
from chronos.response.process_identity import (
    capture_process_identity,
    identity_matches,
    is_protected_identity,
)


class ResponseExecutionError(RuntimeError):
    pass


class ProtectedProcessError(ResponseExecutionError):
    pass


class ResponseRateLimitError(ResponseExecutionError):
    pass


class UnsupportedResponseAction(ResponseExecutionError):
    pass


class ProcessIdentityChangedError(ResponseExecutionError):
    pass


class ResponseExecutor:
    """Execute only after approval, with dry-run, protected PID, and rate guards."""

    def __init__(
        self,
        dry_run: bool | None = None,
        max_actions_per_minute: int | None = None,
        protected_pids: set[int] | None = None,
    ):
        settings = get_settings()
        self.dry_run = settings.RESPONSE_DRY_RUN if dry_run is None else dry_run
        self.max_actions_per_minute = (
            settings.RESPONSE_MAX_ACTIONS_PER_MINUTE
            if max_actions_per_minute is None else max_actions_per_minute
        )
        configured_pids = {
            int(pid.strip()) for pid in settings.RESPONSE_PROTECTED_PIDS.split(",")
            if pid.strip().isdigit()
        }
        if protected_pids is not None:
            configured_pids.update(protected_pids)
        self.protected_pids = configured_pids | {1, os.getpid()}
        self._api_identity = capture_process_identity(os.getpid())
        self._api_identity_file = settings.API_IDENTITY_FILE
        self._attempts: deque[float] = deque()
        self._lock = threading.Lock()
        self._suspended_pids: dict[int, int | None] = {}
        self._validated_pidfd: dict[int, int] = {}
        self._quarantines: dict[str, tuple[str, str, int]] = {}

    def _validate_process_target(self, action: ResponseAction) -> tuple[int, dict, int | None]:
        pid_value = (action.target or {}).get("pid")
        if pid_value is None:
            raise ResponseExecutionError("process action requires a target PID")
        try:
            pid = int(pid_value)
        except (TypeError, ValueError) as exc:
            raise ResponseExecutionError("target PID must be an integer") from exc
        if pid in self.protected_pids or pid <= 1:
            raise ProtectedProcessError(f"PID {pid} is protected")

        expected = (action.target or {}).get("process_identity")
        if not isinstance(expected, dict):
            raise ProcessIdentityChangedError("process identity was not captured when action was created")

        # Open a pidfd before re-reading identity so the eventual signal cannot
        # be redirected to a recycled PID after validation.
        pidfd = None
        if not self.dry_run:
            if not hasattr(os, "pidfd_open"):
                raise ResponseExecutionError("safe process action requires Linux pidfd support")
            try:
                pidfd = os.pidfd_open(pid, 0)
            except OSError as exc:
                raise ProcessIdentityChangedError("target process exited before execution") from exc
        current = capture_process_identity(pid)
        if current is None or not identity_matches(expected, current):
            if pidfd is not None:
                os.close(pidfd)
            raise ProcessIdentityChangedError("target PID, start time, executable, owner, or parent changed")
        if self._is_protected(current):
            if pidfd is not None:
                os.close(pidfd)
            raise ProtectedProcessError(f"PID {pid} matches a protected process identity")
        return pid, current, pidfd

    def _is_protected(self, identity: dict) -> bool:
        if is_protected_identity(identity, self._api_identity):
            return True
        try:
            with open(self._api_identity_file, encoding="utf-8") as handle:
                api_identity = json.load(handle)
            return identity_matches(api_identity, identity)
        except (OSError, ValueError, TypeError):
            if not self.dry_run:
                raise ProcessIdentityChangedError(
                    "API protected-process identity is unavailable; execution is blocked"
                )
            return False

    def _take_rate_limit_slot(self) -> None:
        now = time.monotonic()
        with self._lock:
            while self._attempts and now - self._attempts[0] >= 60.0:
                self._attempts.popleft()
            if self.max_actions_per_minute <= 0 or len(self._attempts) >= self.max_actions_per_minute:
                raise ResponseRateLimitError("response action rate limit exceeded")
            self._attempts.append(now)

    def _perform_os_action(self, action: ResponseAction) -> dict:
        target = action.target or {}
        try:
            if action.action_type == ActionType.ISOLATE_PROCESS:
                pid = int(target["pid"])
                pidfd = self._validated_pidfd.get(pid)
                if pidfd is None:
                    return {"success": False, "details": "Validated process handle is unavailable."}
                expected = target.get("process_identity")
                current = capture_process_identity(pid)
                if current is None or not isinstance(expected, dict) or not identity_matches(expected, current):
                    self._validated_pidfd.pop(pid, None)
                    os.close(pidfd)
                    raise ProcessIdentityChangedError(
                        "target PID, start time, executable, owner, or parent changed immediately before execution"
                    )
                if self._is_protected(current):
                    self._validated_pidfd.pop(pid, None)
                    os.close(pidfd)
                    raise ProtectedProcessError(f"PID {pid} became protected before execution")
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
                except Exception:
                    self._validated_pidfd.pop(pid, None)
                    os.close(pidfd)
                    raise
                self._validated_pidfd.pop(pid, None)
                self._suspended_pids[pid] = pidfd
                return {"success": True, "details": f"Suspended PID {pid} with SIGSTOP."}

            if action.action_type == ActionType.QUARANTINE_FILE:
                source = str(target.get("target_path") or target.get("path") or "")
                if not source or not os.path.isfile(source) or os.path.islink(source):
                    return {"success": False, "details": "Regular target file is unavailable."}
                original_mode = Path(source).stat().st_mode & 0o777
                quarantine_dir = get_settings().QUARANTINE_DIR
                os.makedirs(quarantine_dir, exist_ok=True)
                destination = os.path.join(
                    quarantine_dir, f"{os.path.basename(source)}.{uuid.uuid4().hex[:8]}"
                )
                shutil.move(source, destination)
                os.chmod(destination, 0o000)
                self._quarantines[action.response_id] = (source, destination, original_mode)
                return {"success": True, "details": f"Quarantined file to {destination}."}

            if action.action_type == ActionType.ALERT_ONLY:
                return {"success": True, "details": "Alert action recorded; no external notifier is configured."}

            raise UnsupportedResponseAction(
                f"{action.action_type.value} has no host executor implementation"
            )
        except ResponseExecutionError:
            raise
        except Exception as exc:
            return {"success": False, "details": f"Execution failed ({type(exc).__name__})."}

    def _run(self, action: ResponseAction) -> ResponseAction:
        if action.action_type == ActionType.ISOLATE_PROCESS:
            pid, _, pidfd = self._validate_process_target(action)
            if pidfd is not None:
                self._validated_pidfd[pid] = pidfd
        try:
            self._take_rate_limit_slot()
        except Exception:
            if action.action_type == ActionType.ISOLATE_PROCESS and pidfd is not None:
                self._validated_pidfd.pop(pid, None)
                os.close(pidfd)
            raise
        if self.dry_run:
            action.status = "simulated"
            action.triggered_by += " | simulated: no host action was performed"
            return action
        result = self._perform_os_action(action)
        action.status = "executed" if result["success"] else "failed"
        action.triggered_by += f" | {result['details']}"
        return action

    def execute(self, action: ResponseAction) -> ResponseAction:
        if action.mode == ResponseMode.RECOMMEND:
            raise ResponseExecutionError(
                f"{action.action_type.value} requires analyst approval (policy={action.policy_name})"
            )
        return self._run(action)

    def approve_and_execute(self, action: ResponseAction, approved_by: str) -> ResponseAction:
        if action.status != "awaiting_approval":
            raise ResponseExecutionError(f"action {action.response_id} is not awaiting approval")
        if not approved_by.strip():
            raise ResponseExecutionError("approver identity is required")
        action.triggered_by += f" | approved_by:{approved_by.strip()}"
        return self._run(action)

    def rollback(self, action: ResponseAction) -> dict:
        """Undo supported side effects that this executor recorded in this process."""
        if self.dry_run:
            return {"success": False, "details": "No side effect exists in dry-run mode."}
        if action.action_type == ActionType.ISOLATE_PROCESS:
            pid = int((action.target or {}).get("pid", 0))
            if pid not in self._suspended_pids:
                return {"success": False, "details": "This executor did not suspend that PID."}
            pidfd = self._suspended_pids.pop(pid)
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            finally:
                if pidfd is not None:
                    os.close(pidfd)
            return {"success": True, "details": f"Resumed PID {pid} with SIGCONT."}
        if action.action_type == ActionType.QUARANTINE_FILE:
            saved = self._quarantines.get(action.response_id)
            if not saved:
                return {"success": False, "details": "No quarantine record is available for rollback."}
            source, destination, mode = saved
            if os.path.exists(source) or not os.path.isfile(destination):
                return {"success": False, "details": "Rollback path is unavailable or occupied."}
            shutil.move(destination, source)
            os.chmod(source, mode)
            del self._quarantines[action.response_id]
            return {"success": True, "details": f"Restored file to {source}."}
        return {"success": False, "details": "This action has no rollback implementation."}
