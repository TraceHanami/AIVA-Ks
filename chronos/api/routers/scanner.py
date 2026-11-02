"""CHRONOS API — File & Directory Scanner Router."""
from __future__ import annotations

import asyncio
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from chronos.config.settings import get_settings
from chronos.intelligence.scanner import ScanRejectedError, SignatureEngine

router = APIRouter(tags=["Scanner"])
scanner = SignatureEngine()


class ScanRequest(BaseModel):
    path: str
    max_files: int = Field(default=200, ge=1, le=200)


@router.post("/scan/file")
async def scan_file_endpoint(req: ScanRequest):
    try:
        res = await asyncio.wait_for(
            asyncio.to_thread(scanner.scan_file, req.path, get_settings().SCAN_TIMEOUT_SECONDS),
            timeout=get_settings().SCAN_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="File path not found") from exc
    except ScanRejectedError as exc:
        code = 413 if "size limit" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=408, detail="File scan timed out") from exc
    return {
        "status": "threat_detected" if res.is_threat else "clean",
        "result": {
            "path": res.target_path,
            "is_threat": res.is_threat,
            "threat_name": res.threat_name,
            "threat_type": res.threat_type,
            "severity": res.severity,
            "confidence": res.confidence,
            "sha256": res.sha256,
            "description": res.description,
        }
    }


@router.post("/scan/directory")
async def scan_directory_endpoint(req: ScanRequest):
    try:
        threats = await asyncio.wait_for(
            asyncio.to_thread(
                scanner.scan_directory, req.path, req.max_files, get_settings().SCAN_TIMEOUT_SECONDS,
            ),
            timeout=get_settings().SCAN_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Directory path not found") from exc
    except ScanRejectedError as exc:
        code = 413 if "size limit" in str(exc) else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=408, detail="Directory scan timed out") from exc
    return {
        "scanned_path": req.path,
        "threats_found_count": len(threats),
        "threats": [
            {
                "path": t.target_path,
                "threat_name": t.threat_name,
                "severity": t.severity,
                "confidence": t.confidence,
                "sha256": t.sha256,
                "description": t.description,
            }
            for t in threats
        ]
    }
