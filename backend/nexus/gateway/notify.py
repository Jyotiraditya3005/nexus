"""Optional approval notifications to a webhook (the `text` field makes it work with Slack as is)."""
from __future__ import annotations

import asyncio
import logging

import httpx

from ..config import get_settings
from ..db.models import Execution

logger = logging.getLogger("nexus.notify")
_tasks: set[asyncio.Task] = set()


async def _send(url: str, payload: dict) -> None:
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            (await client.post(url, json=payload)).raise_for_status()
    except httpx.HTTPError as exc:
        logger.warning("approval notification failed: %s", type(exc).__name__)


def approval_requested(ex: Execution, agent_name: str) -> None:
    """Never includes the arguments: the channel may be readable by people who should not see them."""
    url = get_settings().approval_webhook_url
    if not url:
        return
    text = f"NEXUS: {agent_name} wants to run {ex.server_name}.{ex.tool_name} ({ex.risk_level} risk). Approval needed."
    task = asyncio.create_task(_send(url, {"text": text, "execution_id": ex.id, "risk_level": ex.risk_level}))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
