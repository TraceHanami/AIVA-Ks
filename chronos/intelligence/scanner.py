"""
CHRONOS Intelligence Package — Signature & File Scanning Engine.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from dataclasses import dataclass

from chronos.config.settings import get_settings


@dataclass
class ScanResult:
    target_path: str
    is_threat: bool
    threat_name: str | None = None
    threat_type: str | None = None
    severity: str = "CLEAN"
    confidence: float = 0.0
    sha256: str = ""
    description: str = "Clean file"


class ScanRejectedError(ValueError):
    """The requested file violates scanner safety limits."""


MALICIOUS_PATTERNS = [
    (re.compile(r"bash\s+-i\s+>&?\s*/dev/tcp/"), "ReverseShell.Bash.Generic", "Reverse Shell", "CRITICAL", 0.95),
    (re.compile(r"nc\s+-[eE]\s+/bin/(ba)?sh"), "ReverseShell.Netcat.Exec", "Reverse Shell", "CRITICAL", 0.95),
    (re.compile(r"stratum\+tcp://"), "CryptoMiner.Stratum.Config", "Crypto Miner", "HIGH", 0.85),
    (re.compile(r"eval\(base64_decode\("), "Dropper.Base64.PHP", "Payload Dropper", "HIGH", 0.90),
    (re.compile(r"echo\s+['\"][A-Za-z0-9+/=]+['\"]?\s*\|\s*base64"), "Linux.Dropper.Base64Exec", "Payload Dropper", "CRITICAL", 0.95),
    (re.compile(r"wget\s+.*\|\s*(ba)?sh"), "Linux.Downloader.WgetPipeBash", "Payload Dropper", "CRITICAL", 0.90),
    (re.compile(r"import\s+pty;\s*pty\.spawn\("), "InteractiveShell.Python.Spawn", "Reverse Shell Staging", "MEDIUM", 0.80),
]


class SignatureEngine:
    def __init__(self, max_file_bytes: int | None = None, timeout_seconds: float | None = None):
        settings = get_settings()
        self.max_file_bytes = max_file_bytes or settings.SCAN_MAX_FILE_BYTES
        self.timeout_seconds = timeout_seconds or settings.SCAN_TIMEOUT_SECONDS

    @staticmethod
    def _open_without_symlinks(filepath: str) -> int:
        absolute = os.path.abspath(filepath)
        parts = [part for part in absolute.split(os.sep) if part]
        directory_fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for index, part in enumerate(parts):
                # O_NONBLOCK prevents opening a FIFO or device from stalling the
                # API before fstat rejects anything other than a regular file.
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                if index < len(parts) - 1:
                    flags |= os.O_DIRECTORY
                next_fd = os.open(part, flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            return directory_fd
        except Exception:
            os.close(directory_fd)
            raise

    def scan_file(self, filepath: str, timeout_seconds: float | None = None) -> ScanResult:
        deadline = time.monotonic() + (timeout_seconds or self.timeout_seconds)
        hasher = hashlib.sha256()
        fd = None
        try:
            fd = self._open_without_symlinks(filepath)
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise ScanRejectedError("Only regular files can be scanned")
            if metadata.st_size > self.max_file_bytes:
                raise ScanRejectedError("File exceeds configured scan size limit")
            with os.fdopen(fd, "rb", closefd=True) as f:
                fd = None
                content_bytes = f.read(self.max_file_bytes + 1)
            if len(content_bytes) > self.max_file_bytes:
                raise ScanRejectedError("File exceeds configured scan size limit")
            if time.monotonic() > deadline:
                raise ScanRejectedError("File scan timed out")
            hasher.update(content_bytes)
            sha256_hash = hasher.hexdigest()

            text_content = content_bytes.decode("utf-8", errors="ignore")
            for pattern, threat_name, threat_type, severity, confidence in MALICIOUS_PATTERNS:
                if time.monotonic() > deadline:
                    raise ScanRejectedError("File scan timed out")
                if pattern.search(text_content):
                    return ScanResult(
                        target_path=filepath,
                        is_threat=True,
                        threat_name=threat_name,
                        threat_type=threat_type,
                        severity=severity,
                        confidence=confidence,
                        sha256=sha256_hash,
                        description=f"Signature match: {threat_name} ({threat_type})",
                    )
            if time.monotonic() > deadline:
                raise ScanRejectedError("File scan timed out")
            return ScanResult(target_path=filepath, is_threat=False, sha256=sha256_hash)
        except ScanRejectedError:
            raise
        except OSError as exc:
            if exc.errno == 2:
                raise FileNotFoundError("File not found") from exc
            if exc.errno in {40, 20}:  # ELOOP / ENOTDIR from a symlink or unsafe path.
                raise ScanRejectedError("Symlink paths are not scanned") from exc
            return ScanResult(target_path=filepath, is_threat=False, description="File is unavailable")
        finally:
            if fd is not None:
                os.close(fd)

    def scan_directory(self, dirpath: str, max_files: int = 300, timeout_seconds: float | None = None) -> list[ScanResult]:
        deadline = time.monotonic() + (timeout_seconds or self.timeout_seconds)
        max_files = max(1, min(max_files, get_settings().SCAN_MAX_FILES))
        results = []
        scanned = 0
        try:
            directory_fd = self._open_without_symlinks(dirpath)
        except OSError as exc:
            if exc.errno == 2:
                raise FileNotFoundError("Directory not found") from exc
            raise ScanRejectedError("Symlink directories are not scanned") from exc
        try:
            if not stat.S_ISDIR(os.fstat(directory_fd).st_mode):
                raise ScanRejectedError("Only directories can be scanned recursively")
        finally:
            os.close(directory_fd)
        for root, dirs, files in os.walk(dirpath, followlinks=False):
            dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(root, name))]
            for file in files:
                if scanned >= max_files:
                    break
                if time.monotonic() >= deadline:
                    raise ScanRejectedError("Directory scan timed out")
                full_path = os.path.join(root, file)
                scanned += 1
                try:
                    res = self.scan_file(full_path, timeout_seconds=max(0.01, deadline-time.monotonic()))
                except ScanRejectedError as exc:
                    if "timed out" in str(exc).lower():
                        raise
                    continue
                if res.is_threat:
                    results.append(res)
        return results
