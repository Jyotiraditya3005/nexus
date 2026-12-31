from __future__ import annotations

import functools

from mcp.server.mcpserver.exceptions import ToolError


def reports(*expected: type[Exception]):
    """
    Pass these errors on to the caller. The SDK replaces any other exception
    with a generic message, which would leave an agent unable to fix its SQL.
    """

    def decorate(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except expected as exc:
                raise ToolError(str(exc) or type(exc).__name__) from exc

        return wrapper

    return decorate
