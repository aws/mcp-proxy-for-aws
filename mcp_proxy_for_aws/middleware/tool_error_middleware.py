# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import anyio
import httpx2
import logging
import mcp.types as mt
from collections.abc import Iterator
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp import MCPError


logger = logging.getLogger(__name__)


def _walk_chain(error: BaseException, *, include_context: bool) -> Iterator[BaseException]:
    """Yield the error and the errors it is chained to, each of them once.

    The chain can be a circle: when an error is raised again while an error it caused
    is being handled, its ``__context__`` is that second error, whose ``__cause__`` is
    the first one.

    Args:
        error: The error to start from
        include_context: Whether to follow ``__context__`` where there is no ``__cause__``
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or (current.__context__ if include_context else None)


class ToolErrorMiddleware(Middleware):
    """Middleware that ensures tool calls never hang and always return a response.

    Implements two layers of protection:
    1. Timeout — bounds how long a tool call can take, breaking any hang.
    2. Error propagation — catches any error and returns an error message
       to the agent so it always gets a response.

    Reconnection is handled automatically by fastmcp on every tool call.
    """

    def __init__(
        self,
        tool_call_timeout: float = 300.0,
    ) -> None:
        """Initialize the middleware.

        Args:
            tool_call_timeout: Maximum seconds a tool call may take before being
                cancelled.
        """
        super().__init__()
        self._tool_call_timeout = tool_call_timeout

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Wrap tool calls with timeout and error handling."""
        try:
            with anyio.fail_after(self._tool_call_timeout):
                return await call_next(context)
        except Exception as e:
            tool_name = context.message.name
            # Transport errors and timeouts often have no text, so name the root cause too.
            *_, root = _walk_chain(e, include_context=False)
            detail = f'{e} ({type(root).__name__})'
            logger.error('Tool call %r failed: %s.', tool_name, detail)
            message = f'Tool call {tool_name!r} failed: {detail}. Please retry.'
            if self._is_credential_error(e):
                message = (
                    f'Tool call {tool_name!r} failed due to expired or invalid AWS credentials.'
                    ' Please refresh your credentials and retry.'
                    ' The proxy will automatically use the new credentials on the next request.'
                )
            raise ToolError(message) from e

    @staticmethod
    def _is_credential_error(error: Exception) -> bool:
        """Check if the error is likely caused by expired or invalid credentials.

        Walks the exception chain (__cause__/__context__) because the
        error may be wrapped.  isinstance already respects the MRO, so
        subclasses are caught too.  The SDK reports a rejected request as an
        MCPError rather than an HTTPStatusError; the transport hook gives that
        error the HTTP status as its code.
        """
        for current in _walk_chain(error, include_context=True):
            if isinstance(current, httpx2.HTTPStatusError) and current.response.status_code in (
                401,
                403,
            ):
                return True
            if isinstance(current, MCPError) and current.code in (401, 403):
                return True
            if isinstance(current, ValueError) and 'credentials' in str(current).lower():
                return True
        return False
