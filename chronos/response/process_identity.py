"""Capture and revalidate process identity before a host response action."""
from __future__ import annotations

import os
from typing import Any

import psutil


SSHD_EXECUTABLES = {
    "/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd", "/bin/sshd",
}


def capture_process_identity(pid: int) -> dict[str, Any] | None:
    try:
        process = psutil.Process(pid)
        with process.oneshot():
            return {
                "pid": process.pid,
                "start_time": process.create_time(),
                "exe": os.path.realpath(process.exe()),
                "uid": process.uids().real,
                "ppid": process.ppid(),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, ValueError):
        return None


def identity_matches(expected: dict[str, Any], current: dict[str, Any]) -> bool:
    return (
        int(expected.get("pid", -1)) == int(current.get("pid", -2))
        and abs(float(expected.get("start_time", -1)) - float(current.get("start_time", -2))) < 0.001
        and os.path.realpath(str(expected.get("exe", ""))) == os.path.realpath(str(current.get("exe", "!")))
        and int(expected.get("uid", -1)) == int(current.get("uid", -2))
        and int(expected.get("ppid", -1)) == int(current.get("ppid", -2))
    )


def is_protected_identity(identity: dict[str, Any], api_identity: dict[str, Any] | None = None) -> bool:
    pid = int(identity["pid"])
    exe = os.path.realpath(str(identity.get("exe", "")))
    uid = int(identity.get("uid", -1))
    ppid = int(identity.get("ppid", -1))

    if pid <= 1:
        return True
    if api_identity and identity_matches(api_identity, identity):
        return True

    configured_pid = os.getenv("AIVA_COLLECTOR_PID", "")
    configured_exe = os.getenv("AIVA_COLLECTOR_EXE", "")
    if configured_pid.isdigit() and pid == int(configured_pid) and configured_exe:
        expected_exe = os.path.realpath(configured_exe)
        expected_uid = int(os.getenv("AIVA_COLLECTOR_UID", "0"))
        expected_parent = int(os.getenv("AIVA_COLLECTOR_PPID", "1"))
        if exe == expected_exe and uid == expected_uid and ppid == expected_parent:
            return True

    if exe in SSHD_EXECUTABLES and uid == 0:
        if ppid == 1:
            return True
        parent = capture_process_identity(ppid)
        if parent and parent.get("exe") == exe and int(parent.get("uid", -1)) == 0:
            return True

    return False
