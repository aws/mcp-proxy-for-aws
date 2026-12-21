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
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp import MCPError
from mcp.types import INVALID_REQUEST
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from mcp_proxy_for_aws.proxy import AWSMCPProxyClientFactory


logger = logging.getLogger(__name__)

# JSON-RPC error code the AWS MCP Server returns for a session it no longer knows.
SESSION_NOT_FOUND = -30001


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
        client_factory: 'AWSMCPProxyClientFactory | None' = None,
    ) -> None:
        """Initialize the middleware.

        Args:
            tool_call_timeout: Maximum seconds a tool call may take before being
                cancelled.
            client_factory: When given, a call that fails because the backend no
                longer knows the session opens a new session and is retried once.
        """
        super().__init__()
        self._tool_call_timeout = tool_call_timeout
        self._client_factory = client_factory

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Wrap tool calls with timeout and error handling."""
        try:
            with anyio.fail_after(self._tool_call_timeout):
                return await self._call_with_session_recovery(context, call_next)
        except Exception as e:
            tool_name = context.message.name
            logger.error('Tool call %r failed: %s.', tool_name, e)
            message = f'Tool call {tool_name!r} failed: {e}. Please retry.'
            if self._is_credential_error(e):
                message = (
                    f'Tool call {tool_name!r} failed due to expired or invalid AWS credentials.'
                    ' Please refresh your credentials and retry.'
                    ' The proxy will automatically use the new credentials on the next request.'
                )
            raise ToolError(message) from e

    async def _call_with_session_recovery(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Call the tool, and once more on a new backend session if the old one expired."""
        if self._client_factory is None:
            return await call_next(context)
        generation = self._client_factory.generation
        try:
            return await call_next(context)
        except Exception as e:
            if not self._is_session_expired_error(e):
                raise
            logger.warning(
                'Backend session expired during tool call %r; opening a new session and retrying.',
                context.message.name,
            )
            await self._client_factory.reconnect(generation)
            return await call_next(context)

    @staticmethod
    def _is_session_expired_error(error: Exception) -> bool:
        """Check if the backend rejected the request because it no longer knows the session.

        The MCP spec has the server answer HTTP 404 for a session it terminated. The AWS MCP
        Server puts a JSON-RPC error with code ``-30001`` in that reply; a server that sends no
        JSON-RPC body is reported by the SDK as ``INVALID_REQUEST`` "Session terminated".
        """
        current: BaseException | None = error
        while current is not None:
            if isinstance(current, MCPError) and (
                current.code == SESSION_NOT_FOUND
                or (current.code == INVALID_REQUEST and current.message == 'Session terminated')
            ):
                return True
            current = current.__cause__ or current.__context__
        return False

    @staticmethod
    def _is_credential_error(error: Exception) -> bool:
        """Check if the error is likely caused by expired or invalid credentials.

        Walks the exception chain (__cause__/__context__) because the
        error may be wrapped.  isinstance already respects the MRO, so
        subclasses are caught too.  The SDK reports a rejected request as an
        MCPError rather than an HTTPStatusError; the transport hook gives that
        error the HTTP status as its code.
        """
        current: BaseException | None = error
        while current is not None:
            if isinstance(current, httpx2.HTTPStatusError) and current.response.status_code in (
                401,
                403,
            ):
                return True
            if isinstance(current, MCPError) and current.code in (401, 403):
                return True
            if isinstance(current, ValueError) and 'credentials' in str(current).lower():
                return True
            current = current.__cause__ or current.__context__
        return False
