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

"""Unit tests for ToolErrorMiddleware."""

import anyio
import httpx2
import mcp.types as mt
import pytest
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import MiddlewareContext
from fastmcp.tools import ToolResult
from mcp import MCPError
from mcp_proxy_for_aws.middleware.tool_error_middleware import ToolErrorMiddleware
from unittest.mock import AsyncMock, Mock


def _make_context(tool_name: str = 'test_tool') -> MiddlewareContext[mt.CallToolRequestParams]:
    """Create a minimal MiddlewareContext for tool calls."""
    params = Mock(spec=mt.CallToolRequestParams)
    params.name = tool_name
    return MiddlewareContext[mt.CallToolRequestParams](
        message=params,
        type='request',
        method='tools/call',
    )


def _make_middleware(tool_call_timeout: float = 5.0) -> ToolErrorMiddleware:
    """Create a ToolErrorMiddleware with mocked dependencies."""
    return ToolErrorMiddleware(tool_call_timeout=tool_call_timeout)


class TestToolErrorMiddleware:
    """Test cases for ToolErrorMiddleware."""

    @pytest.mark.asyncio
    async def test_passes_through_on_success(self):
        """Successful tool calls pass through unchanged."""
        middleware = _make_middleware()
        expected = ToolResult(content=[mt.TextContent(type='text', text='ok')])
        call_next = AsyncMock(return_value=expected)
        context = _make_context()

        result = await middleware.on_call_tool(context, call_next)

        assert result is expected
        call_next.assert_awaited_once_with(context)

    @pytest.mark.asyncio
    async def test_catches_exception_raises_tool_error(self):
        """Exceptions are caught and raised as ToolError."""
        middleware = _make_middleware()
        call_next = AsyncMock(side_effect=MCPError(code=-1, message='Connection closed'))
        context = _make_context()

        with pytest.raises(ToolError, match='Connection closed'):
            await middleware.on_call_tool(context, call_next)

    @pytest.mark.asyncio
    async def test_timeout_raises_tool_error(self):
        """Tool calls that exceed the timeout raise a ToolError."""
        middleware = _make_middleware(tool_call_timeout=0.1)

        async def hang_forever(context: MiddlewareContext[mt.CallToolRequestParams]) -> ToolResult:
            await anyio.sleep(999)
            return ToolResult(content=[])  # unreachable

        context = _make_context(tool_name='slow_tool')

        with pytest.raises(ToolError, match='slow_tool'):
            await middleware.on_call_tool(context, hang_forever)

    @pytest.mark.asyncio
    async def test_credential_error_suggests_profile(self):
        """Credential errors suggest using long-lived credentials."""
        middleware = _make_middleware()
        response = Mock(spec=httpx2.Response)
        response.status_code = 401
        call_next = AsyncMock(
            side_effect=httpx2.HTTPStatusError('Unauthorized', request=Mock(), response=response)
        )
        context = _make_context()

        with pytest.raises(ToolError, match='expired or invalid AWS credentials') as exc_info:
            await middleware.on_call_tool(context, call_next)
        assert 'refresh your credentials' in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_credential_error_on_403(self):
        """403 Forbidden is recognised as a credential error."""
        middleware = _make_middleware()
        response = Mock(spec=httpx2.Response)
        response.status_code = 403
        call_next = AsyncMock(
            side_effect=httpx2.HTTPStatusError('Forbidden', request=Mock(), response=response)
        )
        context = _make_context()

        with pytest.raises(ToolError, match='expired or invalid AWS credentials'):
            await middleware.on_call_tool(context, call_next)

    @pytest.mark.asyncio
    async def test_credential_error_wrapped_in_cause(self):
        """401 wrapped via __cause__ is still detected."""
        middleware = _make_middleware()
        response = Mock(spec=httpx2.Response)
        response.status_code = 401
        inner = httpx2.HTTPStatusError('Unauthorized', request=Mock(), response=response)
        outer = RuntimeError('request failed')
        outer.__cause__ = inner

        call_next = AsyncMock(side_effect=outer)
        context = _make_context()

        with pytest.raises(ToolError, match='expired or invalid AWS credentials'):
            await middleware.on_call_tool(context, call_next)

    @pytest.mark.asyncio
    async def test_credential_error_wrapped_in_context(self):
        """401 wrapped via __context__ (implicit chaining) is still detected."""
        middleware = _make_middleware()
        response = Mock(spec=httpx2.Response)
        response.status_code = 401
        inner = httpx2.HTTPStatusError('Unauthorized', request=Mock(), response=response)
        outer = RuntimeError('wrapped')
        outer.__context__ = inner

        call_next = AsyncMock(side_effect=outer)
        context = _make_context()

        with pytest.raises(ToolError, match='expired or invalid AWS credentials'):
            await middleware.on_call_tool(context, call_next)

    @pytest.mark.asyncio
    async def test_non_credential_error_no_suggestion(self):
        """Non-credential errors do not suggest credential remediation."""
        middleware = _make_middleware()
        call_next = AsyncMock(side_effect=RuntimeError('transport died'))
        context = _make_context()

        with pytest.raises(ToolError) as exc_info:
            await middleware.on_call_tool(context, call_next)
        assert '--profile' not in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_credential_error_from_missing_credentials_valueerror(self):
        """ValueError about missing credentials is recognised as a credential error."""
        middleware = _make_middleware()
        call_next = AsyncMock(
            side_effect=ValueError(
                'No AWS credentials available. Configure credentials or use --skip-auth.'
            )
        )
        context = _make_context()

        with pytest.raises(ToolError, match='expired or invalid AWS credentials'):
            await middleware.on_call_tool(context, call_next)


class TestCredentialErrorFromTheSdk:
    """The SDK reports a rejected request as an MCPError carrying the HTTP status as its code."""

    @pytest.mark.parametrize('code', [401, 403])
    def test_mcp_error_with_a_rejection_status_is_a_credential_error(self, code):
        """A 401 or 403 code marks the error as a credential error."""
        assert ToolErrorMiddleware._is_credential_error(MCPError(code=code, message='denied'))

    def test_wrapped_mcp_error_is_a_credential_error(self):
        """The chain is walked, so a wrapped error is still found."""
        wrapper = RuntimeError('wrapped')
        wrapper.__cause__ = MCPError(code=403, message='denied')
        assert ToolErrorMiddleware._is_credential_error(wrapper)

    @pytest.mark.parametrize('code', [-32603, 404, 500])
    def test_other_mcp_errors_are_not(self, code):
        """Other codes are not credential errors."""
        assert not ToolErrorMiddleware._is_credential_error(MCPError(code=code, message='x'))


def _make_factory(generation: int = 1) -> Mock:
    """Create a mock client factory that records reconnects."""
    factory = Mock()
    factory.generation = generation
    factory.reconnect = AsyncMock()
    return factory


def _session_expired() -> MCPError:
    """The error the AWS MCP Server returns for a session it no longer knows."""
    return MCPError(
        code=-30001,
        message='The provided SessionId was not found or has expired, '
        'please re-initialize your connection.',
    )


class TestSessionRecovery:
    """A call that fails on an expired backend session gets a new session and one retry."""

    @pytest.mark.asyncio
    async def test_retries_once_on_a_new_session(self):
        """The call is retried after the factory opens a new session."""
        factory = _make_factory(generation=7)
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        expected = ToolResult(content=[mt.TextContent(type='text', text='ok')])
        call_next = AsyncMock(side_effect=[_session_expired(), expected])

        result = await middleware.on_call_tool(_make_context(), call_next)

        assert result is expected
        factory.reconnect.assert_awaited_once_with(7)
        assert call_next.await_count == 2

    @pytest.mark.asyncio
    async def test_recognises_the_error_wrapped_by_fastmcp(self):
        """FastMCP raises a ToolError whose cause is the backend's MCPError."""
        factory = _make_factory()
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        wrapped = ToolError("Error calling tool 'aws___run_script'")
        wrapped.__cause__ = _session_expired()
        expected = ToolResult(content=[])
        call_next = AsyncMock(side_effect=[wrapped, expected])

        assert await middleware.on_call_tool(_make_context(), call_next) is expected
        factory.reconnect.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_recognises_the_sdk_session_terminated_error(self):
        """A 404 without a JSON-RPC body reaches the proxy as 'Session terminated'."""
        factory = _make_factory()
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        expected = ToolResult(content=[])
        call_next = AsyncMock(
            side_effect=[MCPError(code=-32600, message='Session terminated'), expected]
        )

        assert await middleware.on_call_tool(_make_context(), call_next) is expected
        factory.reconnect.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_does_not_retry_other_errors(self):
        """Errors that are not about the session are reported without a retry."""
        factory = _make_factory()
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        call_next = AsyncMock(side_effect=MCPError(code=-32600, message='Invalid request'))

        with pytest.raises(ToolError, match='Invalid request'):
            await middleware.on_call_tool(_make_context(), call_next)
        factory.reconnect.assert_not_awaited()
        call_next.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_retries_only_once(self):
        """If the new session fails too, the error is reported and not retried again."""
        factory = _make_factory()
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        call_next = AsyncMock(side_effect=[_session_expired(), _session_expired()])

        with pytest.raises(ToolError, match='SessionId was not found'):
            await middleware.on_call_tool(_make_context(), call_next)
        factory.reconnect.assert_awaited_once()
        assert call_next.await_count == 2

    @pytest.mark.asyncio
    async def test_reports_a_failed_reconnect(self):
        """A reconnect that fails is reported as the tool call's error."""
        factory = _make_factory()
        factory.reconnect = AsyncMock(side_effect=MCPError(code=-32603, message='down'))
        middleware = ToolErrorMiddleware(tool_call_timeout=5.0, client_factory=factory)
        call_next = AsyncMock(side_effect=_session_expired())

        with pytest.raises(ToolError, match='down'):
            await middleware.on_call_tool(_make_context(), call_next)
        call_next.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_without_a_factory_the_error_is_reported(self):
        """Without a client factory the middleware keeps its old behavior."""
        middleware = _make_middleware()
        call_next = AsyncMock(side_effect=_session_expired())

        with pytest.raises(ToolError, match='SessionId was not found'):
            await middleware.on_call_tool(_make_context(), call_next)
        call_next.assert_awaited_once()
