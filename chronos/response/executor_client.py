"""Small local IPC client for the privileged response executor."""
from __future__ import annotations

import asyncio
import json

from chronos.config.settings import get_settings


async def submit_executor_command(action_id: str, operation: str = "execute",
                                  socket_path: str | None = None) -> dict:
    settings = get_settings()
    reader, writer = await asyncio.wait_for(
        asyncio.open_unix_connection(socket_path or settings.EXECUTOR_SOCKET_PATH), timeout=2.0
    )
    try:
        writer.write((json.dumps({"action_id": action_id, "operation": operation}) + "\n").encode())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=10.0)
        if not line:
            raise RuntimeError("executor closed the connection without a result")
        return json.loads(line)
    finally:
        writer.close()
        await writer.wait_closed()
