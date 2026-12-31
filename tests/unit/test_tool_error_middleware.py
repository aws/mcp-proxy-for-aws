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
import signal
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

        with pytest.raises(ToolError, match=r"'slow_tool' failed: .*\(TimeoutError\)"):
            await middleware.on_call_tool(context, hang_forever)

    @pytest.mark.asyncio
    async def test_transport_error_without_text_names_the_root_cause(self, caplog):
        """A reset connection has no text, so its type is reported."""
        middleware = _make_middleware()
        error = ToolError("Error calling tool 'test_tool': ")
        error.__cause__ = httpx2.ConnectError('')
        call_next = AsyncMock(side_effect=error)

        with pytest.raises(ToolError, match=r'\(ConnectError\)\. Please retry'):
            await middleware.on_call_tool(_make_context(), call_next)
        assert '(ConnectError)' in caplog.text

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


@pytest.mark.skipif(not hasattr(signal, 'SIGALRM'), reason='needs SIGALRM')
class TestCircularExceptionChain:
    """An error whose chain leads back to itself is still answered."""

    @pytest.fixture(autouse=True)
    def _stop_an_endless_loop(self):
        """Fail after five seconds; a loop that never awaits cannot be cancelled by asyncio."""

        def on_alarm(signum, frame):
            raise TimeoutError('The exception chain was walked without end')

        previous = signal.signal(signal.SIGALRM, on_alarm)
        signal.alarm(5)
        yield
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)

    @pytest.mark.asyncio
    async def test_error_raised_again_while_its_wrapper_is_handled(self):
        """A failed reconnect raises the cause of the error that is being handled."""

        async def reconnect(context: MiddlewareContext[mt.CallToolRequestParams]) -> ToolResult:
            lost = httpx2.ConnectError('All connection attempts failed')
            try:
                raise RuntimeError('Client failed to connect') from lost
            except RuntimeError:
                raise lost

        with pytest.raises(ToolError, match=r'attempts failed \(ConnectError\)'):
            await _make_middleware().on_call_tool(_make_context(), reconnect)

    @pytest.mark.asyncio
    async def test_errors_that_name_each_other_as_cause(self):
        """The search for the root cause ends as well."""
        error = RuntimeError('first')
        error.__cause__ = ValueError('second')
        error.__cause__.__cause__ = error
        call_next = AsyncMock(side_effect=error)

        with pytest.raises(ToolError, match=r'first \(ValueError\)'):
            await _make_middleware().on_call_tool(_make_context(), call_next)
