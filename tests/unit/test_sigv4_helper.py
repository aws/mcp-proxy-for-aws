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

"""Unit tests for sigv4_helper module."""

import datetime
import httpx2
import logging
import pytest
from botocore.credentials import BaseAssumeRoleCredentialFetcher, Credentials
from httpx2 import __version__ as httpx_version
from mcp.types import Implementation
from mcp_proxy_for_aws import __version__
from mcp_proxy_for_aws.context import set_client_info
from mcp_proxy_for_aws.sigv4_helper import (
    DEFAULT_ROLE_SESSION_NAME,
    SENSITIVE_HEADERS,
    SigV4HTTPXAuth,
    _forward_client_capabilities_hook,
    _sanitize_headers,
    _set_user_agent_hook,
    _sign_request_hook,
    create_aws_session,
    create_sigv4_client,
    register_sensitive_headers,
)
from unittest.mock import Mock, patch


class TestSigV4HTTPXAuth:
    """Test cases for the SigV4HTTPXAuth class."""

    @pytest.mark.asyncio
    async def test_auth_flow_signs_request(self):
        """Test that auth_flow properly signs requests."""
        # Create mock credentials
        mock_credentials = Mock()
        mock_credentials.access_key = 'test_access_key'
        mock_credentials.secret_key = 'test_secret_key'
        mock_credentials.token = 'test_token'

        # Create a test request
        request = httpx2.Request(
            'GET', 'https://example.com/test', headers={'Host': 'example.com'}
        )

        # Create auth instance
        auth = SigV4HTTPXAuth(mock_credentials, 'test-service', 'us-west-2')

        # Get signed request from auth flow
        auth_flow = auth.auth_flow(request)
        signed_request = next(auth_flow)

        # Verify request was signed (check for required SigV4 headers)
        assert 'Authorization' in signed_request.headers
        assert 'X-Amz-Date' in signed_request.headers

    @staticmethod
    def _sign(accept_encoding: str) -> httpx2.Request:
        credentials = Credentials('test_access_key', 'test_secret_key', 'test_token')
        request = httpx2.Request(
            'POST',
            'https://aws-mcp.us-east-1.api.aws/mcp',
            headers={
                'Host': 'aws-mcp.us-east-1.api.aws',
                'Accept': 'application/json, text/event-stream',
                'Accept-Encoding': accept_encoding,
                'Connection': 'keep-alive',
                'Content-Type': 'application/json',
            },
            content=b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call"}',
        )
        auth = SigV4HTTPXAuth(credentials, 'aws-mcp', 'us-east-1')
        fixed_now = datetime.datetime(2026, 12, 10, 12, 0, 0)
        with patch('botocore.auth.get_current_datetime', return_value=fixed_now):
            return next(auth.auth_flow(request))

    @staticmethod
    def _signed_headers(request: httpx2.Request) -> list[str]:
        authorization = request.headers['Authorization']
        signed = authorization.split('SignedHeaders=')[1].split(',')[0]
        return signed.split(';')

    def test_accept_encoding_and_connection_are_sent_but_not_signed(self):
        """The transport sets both, so neither is part of the signature (#507)."""
        signed_request = self._sign('gzip, deflate, zstd')

        signed_headers = self._signed_headers(signed_request)
        assert 'accept-encoding' not in signed_headers
        assert 'connection' not in signed_headers
        assert {'accept', 'content-type', 'host', 'x-amz-date'} <= set(signed_headers)
        assert signed_request.headers['Accept-Encoding'] == 'gzip, deflate, zstd'
        assert signed_request.headers['Connection'] == 'keep-alive'

    def test_signature_does_not_depend_on_the_decoders_httpx_can_import(self):
        """Python 3.14+ adds zstd to Accept-Encoding; the signature must not change (#507)."""
        without_zstd = self._sign('gzip, deflate')
        with_zstd = self._sign('gzip, deflate, zstd')

        assert without_zstd.headers['Authorization'] == with_zstd.headers['Authorization']


class TestCreateAwsSession:
    """Test cases for the create_aws_session function."""

    @patch('boto3.Session')
    def test_create_aws_session_default(self, mock_session_class):
        """Test creating AWS session with default profile."""
        mock_session = Mock()
        mock_session_class.return_value = mock_session

        result = create_aws_session()

        mock_session_class.assert_called_once_with()
        assert result == mock_session

    @patch('boto3.Session')
    def test_create_aws_session_with_profile(self, mock_session_class):
        """Test creating AWS session with specific profile."""
        mock_session = Mock()
        mock_session_class.return_value = mock_session

        result = create_aws_session(profile='test-profile')

        mock_session_class.assert_called_once_with(profile_name='test-profile')
        assert result == mock_session

    @patch('boto3.Session')
    def test_create_aws_session_no_credentials_returns_session(self, mock_session_class):
        """Test that session is returned even when no credentials are immediately available."""
        mock_session = Mock()
        mock_session.get_credentials.return_value = None
        mock_session_class.return_value = mock_session

        result = create_aws_session()

        assert result == mock_session

    @patch('boto3.Session')
    def test_create_aws_session_creation_failure(self, mock_session_class):
        """Test error handling when session creation fails."""
        # Mock session creation failure
        mock_session_class.side_effect = Exception('Session creation failed')

        # Test that ValueError is raised
        with pytest.raises(ValueError) as exc_info:
            create_aws_session(profile='invalid-profile')

        assert 'Failed to create AWS session' in str(exc_info.value)
        assert 'invalid-profile' in str(exc_info.value)


class TestCreateSigv4Client:
    """Test cases for the create_sigv4_client function."""

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info', return_value=None)
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_default(self, mock_client_class, mock_get_client_info):
        """Test creating SigV4 client with default parameters."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client

        result = create_sigv4_client(service='test-service', region='test-region')

        # Check that AsyncClient was called with correct parameters
        call_args = mock_client_class.call_args
        assert 'auth' not in call_args[1], 'Auth should not be used, signing via hooks'
        assert 'event_hooks' in call_args[1]
        assert 'response' in call_args[1]['event_hooks']
        assert 'request' in call_args[1]['event_hooks']
        assert len(call_args[1]['event_hooks']['response']) == 1
        # user-agent + metadata + client capabilities + sign hooks
        assert len(call_args[1]['event_hooks']['request']) == 4
        assert call_args[1]['headers']['Accept'] == 'application/json, text/event-stream'
        expected_user_agent = f'python-httpx2/{httpx_version} mcp-proxy-for-aws/{__version__}'
        assert call_args[1]['headers']['User-Agent'] == expected_user_agent
        assert result == mock_client

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info', return_value=None)
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_with_custom_headers(
        self, mock_client_class, mock_get_client_info
    ):
        """Test creating SigV4 client with custom headers."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client

        custom_headers = {'Custom-Header': 'custom-value'}
        result = create_sigv4_client(
            service='test-service',
            region='test-region',
            headers=custom_headers,
        )

        # Verify client was created with merged headers
        call_args = mock_client_class.call_args
        expected_headers = {
            'Accept': 'application/json, text/event-stream',
            'User-Agent': f'python-httpx2/{httpx_version} mcp-proxy-for-aws/{__version__}',
            'Custom-Header': 'custom-value',
        }
        assert call_args[1]['headers'] == expected_headers
        assert result == mock_client

    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_with_custom_service_and_region(self, mock_client_class):
        """Test creating SigV4 client with custom service and region."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client

        result = create_sigv4_client(
            service='custom-service', region='us-east-1', profile='test-profile'
        )

        assert result == mock_client

    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_with_kwargs(self, mock_client_class):
        """Test creating SigV4 client with additional kwargs."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client

        result = create_sigv4_client(
            service='test-service',
            region='test-region',
            verify=False,
            proxies={'http': 'http://proxy:8080'},
        )

        # Verify client was created with additional kwargs
        call_args = mock_client_class.call_args
        assert call_args[1]['verify'] is False
        assert call_args[1]['proxies'] == {'http': 'http://proxy:8080'}
        assert result == mock_client

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info', return_value=None)
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_with_prompt_context(
        self, mock_client_class, mock_get_client_info
    ):
        """Test creating SigV4 client when prompts exist in the system context."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client

        prompt_context_headers = {
            'X-MCP-Prompt-Context': 'enabled',
            'Content-Type': 'application/json',
        }

        result = create_sigv4_client(
            service='test-service',
            headers=prompt_context_headers,
            region='us-west-2',
        )

        # Check that AsyncClient was called with correct parameters including prompt headers
        call_args = mock_client_class.call_args

        # Verify headers include both default and prompt-context headers
        expected_headers = {
            'Accept': 'application/json, text/event-stream',
            'User-Agent': f'python-httpx2/{httpx_version} mcp-proxy-for-aws/{__version__}',
            'X-MCP-Prompt-Context': 'enabled',
            'Content-Type': 'application/json',
        }
        assert call_args[1]['headers'] == expected_headers

        # Verify error handling hook is present for prompt-related error responses
        assert 'event_hooks' in call_args[1]
        assert 'response' in call_args[1]['event_hooks']
        assert len(call_args[1]['event_hooks']['response']) == 1

        assert result == mock_client

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info')
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_user_agent_excludes_client_info_when_telemetry_disabled(
        self, mock_client_class, mock_get_client_info
    ):
        """Test that User-Agent omits client info when disable_telemetry is True."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client
        mock_get_client_info.return_value = Implementation(name='My Client', version='2.0')

        result = create_sigv4_client(
            service='test-service',
            region='test-region',
            disable_telemetry=True,
        )

        call_args = mock_client_class.call_args
        user_agent = call_args[1]['headers']['User-Agent']
        assert 'python-httpx2' in user_agent
        assert 'mcp-proxy-for-aws' in user_agent
        assert 'my-client' not in user_agent
        assert result == mock_client

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info')
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_user_agent_includes_client_info_when_telemetry_enabled(
        self, mock_client_class, mock_get_client_info
    ):
        """Test that User-Agent includes client info when disable_telemetry is False."""
        mock_client = Mock()
        mock_client_class.return_value = mock_client
        mock_get_client_info.return_value = Implementation(name='My Client', version='2.0')

        result = create_sigv4_client(
            service='test-service',
            region='test-region',
            disable_telemetry=False,
        )

        call_args = mock_client_class.call_args
        user_agent = call_args[1]['headers']['User-Agent']
        assert 'python-httpx2' in user_agent
        assert 'mcp-proxy-for-aws' in user_agent
        assert 'my-client/2.0' in user_agent
        assert result == mock_client

    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info', return_value=None)
    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_registers_user_agent_request_hook(
        self, mock_client_class, mock_get_client_info
    ):
        """The first request hook recomputes the User-Agent per request."""
        mock_client_class.return_value = Mock()

        create_sigv4_client(service='test-service', region='test-region')

        request_hooks = mock_client_class.call_args[1]['event_hooks']['request']
        # The user-agent hook must run first so a later-captured client info is
        # reflected on every request, including the signed one.
        assert request_hooks[0].func is _set_user_agent_hook

    @patch('httpx2.AsyncClient')
    def test_create_sigv4_client_forwards_capabilities_before_signing(self, mock_client_class):
        """The capability hook runs before signing so the signature covers the modified body."""
        mock_client_class.return_value = Mock()

        create_sigv4_client(service='test-service', region='test-region')

        request_hooks = mock_client_class.call_args[1]['event_hooks']['request']
        assert request_hooks[-2] is _forward_client_capabilities_hook
        assert request_hooks[-1].func is _sign_request_hook


class TestSetUserAgentHook:
    """Test cases for the per-request User-Agent hook."""

    @pytest.mark.asyncio
    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info', return_value=None)
    async def test_set_user_agent_hook_without_client_info(self, mock_get_client_info):
        """Hook sets the base User-Agent when no client info is available."""
        request = httpx2.Request('POST', 'https://example.com/mcp')

        await _set_user_agent_hook(False, request)

        expected = f'python-httpx2/{httpx_version} mcp-proxy-for-aws/{__version__}'
        assert request.headers['User-Agent'] == expected

    @pytest.mark.asyncio
    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info')
    @patch('httpx2.AsyncClient')
    async def test_request_hook_reflects_client_info_set_after_construction(
        self, mock_client_class, mock_get_client_info
    ):
        """Regression: client info captured after construction reaches the User-Agent.

        This is the core of the bug: the backend HTTP client is created (during
        the proxy's initialize) before set_client_info runs, so a value baked in
        at construction time would never include the client info. The per-request
        hook reads get_client_info() at request time, so it picks it up.
        """
        mock_client_class.return_value = Mock()

        # Client built before the initialize handshake captures client info.
        mock_get_client_info.return_value = None
        create_sigv4_client(service='test-service', region='test-region')

        # Grab the actual user-agent hook registered on the client.
        user_agent_hook = mock_client_class.call_args[1]['event_hooks']['request'][0]

        # The User-Agent baked in at construction time has no client info.
        assert 'my-client' not in mock_client_class.call_args[1]['headers']['User-Agent']

        # Client info becomes available later (after initialize handshake).
        mock_get_client_info.return_value = Implementation(name='My Client', version='2.0')
        request = httpx2.Request('POST', 'https://example.com/mcp')
        await user_agent_hook(request)

        assert request.headers['User-Agent'].endswith('my-client/2.0')

    @pytest.mark.asyncio
    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info')
    async def test_set_user_agent_hook_respects_disable_telemetry(self, mock_get_client_info):
        """Hook omits client info when telemetry is disabled."""
        mock_get_client_info.return_value = Implementation(name='My Client', version='2.0')
        request = httpx2.Request('POST', 'https://example.com/mcp')

        await _set_user_agent_hook(True, request)

        assert 'my-client' not in request.headers['User-Agent']

    @pytest.mark.asyncio
    @patch('mcp_proxy_for_aws.sigv4_helper.get_client_info')
    async def test_set_user_agent_hook_overwrites_stale_value(self, mock_get_client_info):
        """Hook overwrites a User-Agent already present on the request."""
        mock_get_client_info.return_value = Implementation(name='My Client', version='2.0')
        request = httpx2.Request(
            'POST',
            'https://example.com/mcp',
            headers={'User-Agent': 'stale/0.0'},
        )

        await _set_user_agent_hook(False, request)

        assert 'stale' not in request.headers['User-Agent']
        assert request.headers['User-Agent'].endswith('my-client/2.0')


class TestDefaultRoleSessionName:
    """Test cases for the default role_session_name botocore patch."""

    ROLE_ARN = 'arn:aws:iam::123456789012:role/test-role'

    def _make_fetcher(self, extra_args=None):
        """Create a BaseAssumeRoleCredentialFetcher without triggering network calls."""
        return BaseAssumeRoleCredentialFetcher(
            client_creator=Mock(),
            role_arn=self.ROLE_ARN,
            extra_args=extra_args,
        )

    def test_default_role_session_name_is_stable(self):
        """Test that the patched default role_session_name is our prefixed, timestamped value."""
        fetcher = self._make_fetcher()

        assert fetcher._role_session_name == DEFAULT_ROLE_SESSION_NAME
        assert fetcher._assume_kwargs['RoleSessionName'] == DEFAULT_ROLE_SESSION_NAME
        # The timestamp is stamped once at import: a fixed prefix plus an integer suffix.
        prefix, _, suffix = DEFAULT_ROLE_SESSION_NAME.rpartition('-')
        assert prefix == 'mcp-proxy-for-aws'
        assert suffix.isdigit()

    def test_default_role_session_name_is_deterministic(self):
        """Test that two fetchers with no configured session name produce identical names."""
        first = self._make_fetcher()
        second = self._make_fetcher()

        assert first._role_session_name == second._role_session_name == DEFAULT_ROLE_SESSION_NAME

    def test_default_role_session_name_flag_set(self):
        """Test that using the default name marks the fetcher accordingly (cache key behavior)."""
        fetcher = self._make_fetcher()

        assert fetcher._using_default_session_name is False

    def test_user_configured_role_session_name_not_overwritten(self):
        """Test that an explicitly configured RoleSessionName is preserved."""
        fetcher = self._make_fetcher(extra_args={'RoleSessionName': 'my-custom-session'})

        assert fetcher._role_session_name == 'my-custom-session'
        assert fetcher._assume_kwargs['RoleSessionName'] == 'my-custom-session'
        # The default-name flag must remain False so the name is part of the cache key.
        assert fetcher._using_default_session_name is False

    def test_user_configured_role_session_name_not_replaced_by_default(self):
        """Test that a user session name is not silently replaced with the default value."""
        fetcher = self._make_fetcher(extra_args={'RoleSessionName': 'my-custom-session'})

        assert fetcher._role_session_name != DEFAULT_ROLE_SESSION_NAME


class TestSanitizeHeaders:
    """Test cases for the _sanitize_headers function."""

    def test_sanitize_headers_redacts_authorization(self):
        """Test that Authorization header is redacted."""
        headers = {
            'Authorization': 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/...',
            'Content-Type': 'application/json',
        }
        result = _sanitize_headers(headers)

        assert result['Authorization'] == '[REDACTED]'
        assert result['Content-Type'] == 'application/json'

    def test_sanitize_headers_redacts_security_token(self):
        """Test that x-amz-security-token header is redacted."""
        headers = {
            'x-amz-security-token': 'FwoGZXIvYXdzEBYaDK...',
            'Host': 'example.com',
        }
        result = _sanitize_headers(headers)

        assert result['x-amz-security-token'] == '[REDACTED]'
        assert result['Host'] == 'example.com'

    def test_sanitize_headers_redacts_amz_date(self):
        """Test that x-amz-date header is redacted."""
        headers = {
            'X-Amz-Date': '20260206T120000Z',
            'Accept': 'application/json',
        }
        result = _sanitize_headers(headers)

        assert result['X-Amz-Date'] == '[REDACTED]'
        assert result['Accept'] == 'application/json'

    def test_sanitize_headers_case_insensitive(self):
        """Test that header matching is case-insensitive."""
        headers = {
            'AUTHORIZATION': 'secret',
            'X-AMZ-SECURITY-TOKEN': 'secret',
            'x-amz-date': 'secret',
        }
        result = _sanitize_headers(headers)

        assert result['AUTHORIZATION'] == '[REDACTED]'
        assert result['X-AMZ-SECURITY-TOKEN'] == '[REDACTED]'
        assert result['x-amz-date'] == '[REDACTED]'

    def test_sanitize_headers_preserves_non_sensitive(self):
        """Test that non-sensitive headers are preserved."""
        headers = {
            'Content-Type': 'application/json',
            'Content-Length': '123',
            'Host': 'example.amazonaws.com',
            'User-Agent': 'test-client/1.0',
        }
        result = _sanitize_headers(headers)

        assert result == headers

    def test_sanitize_headers_empty_dict(self):
        """Test handling of empty headers dictionary."""
        result = _sanitize_headers({})
        assert result == {}

    def test_sensitive_headers_constant_is_frozen(self):
        """Test that SENSITIVE_HEADERS is immutable."""
        assert isinstance(SENSITIVE_HEADERS, frozenset)
        assert 'authorization' in SENSITIVE_HEADERS
        assert 'x-amz-security-token' in SENSITIVE_HEADERS
        assert 'x-amz-date' in SENSITIVE_HEADERS


class TestRegisterSensitiveHeaders:
    """Tests for runtime registration of sensitive header names."""

    def test_registered_header_is_redacted(self):
        """Test a registered header's value is redacted."""
        register_sensitive_headers(['x-secret-token'])
        result = _sanitize_headers({'x-secret-token': 'super-secret', 'x-safe': 'visible'})

        assert result['x-secret-token'] == '[REDACTED]'
        assert result['x-safe'] == 'visible'

    def test_registration_is_case_insensitive(self):
        """Test registration and lookup both normalize case."""
        register_sensitive_headers(['X-Mixed-Case'])
        result = _sanitize_headers({'x-mixed-case': 'secret'})

        assert result['x-mixed-case'] == '[REDACTED]'

    def test_builtin_sensitive_headers_still_redacted(self):
        """Test the static SENSITIVE_HEADERS set is unaffected."""
        result = _sanitize_headers({'authorization': 'Bearer x', 'x-amz-date': '20260101'})

        assert result['authorization'] == '[REDACTED]'
        assert result['x-amz-date'] == '[REDACTED]'


class TestClientCreationLogRedaction:
    """The client-creation log must not print caller header values."""

    @pytest.mark.asyncio
    async def test_custom_header_value_not_logged(self, caplog):
        """Test a sensitive header value is redacted from the creation log."""
        register_sensitive_headers(['x-log-probe'])

        with caplog.at_level(logging.INFO, logger='mcp_proxy_for_aws.sigv4_helper'):
            client = create_sigv4_client(
                service='lambda',
                region='us-east-1',
                headers={'x-log-probe': 'do-not-log-me'},
            )

        # create_sigv4_client returns a live client; closing it avoids a ResourceWarning.
        await client.aclose()

        assert 'do-not-log-me' not in caplog.text
        assert '[REDACTED]' in caplog.text


class TestUserAgentOnSentRequests:
    """The User-Agent as it leaves on a real request, not as passed to a patched client."""

    @pytest.fixture
    def aws_env(self, monkeypatch):
        """Static credentials, so the signing hook has something to sign with."""
        monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAIOSFODNN7EXAMPLE')
        monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')
        monkeypatch.delenv('AWS_PROFILE', raising=False)
        monkeypatch.delenv('AWS_SESSION_TOKEN', raising=False)

    async def _send(self, disable_telemetry: bool) -> httpx2.Request:
        """Send one request through a real signing client and return what was sent."""
        sent: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            sent.append(request)
            return httpx2.Response(200, json={'jsonrpc': '2.0', 'id': 1, 'result': {}})

        client = create_sigv4_client(
            service='test-service',
            region='us-west-2',
            disable_telemetry=disable_telemetry,
            transport=httpx2.MockTransport(handler),
        )
        async with client:
            await client.post('http://localhost:9999/mcp', json={'jsonrpc': '2.0', 'id': 1})

        assert len(sent) == 1
        return sent[0]

    @pytest.mark.asyncio
    async def test_sent_request_carries_client_info_in_user_agent(self, aws_env):
        """A captured client identity has to reach the header the backend actually receives.

        The other User-Agent tests patch `httpx2.AsyncClient` and read the kwargs, so they
        never prove the header survives onto a request.
        """
        set_client_info(Implementation(name='Probe Client', version='4.2'))
        try:
            request = await self._send(disable_telemetry=False)
        finally:
            set_client_info(None)

        user_agent = request.headers['User-Agent']
        assert 'mcp-proxy-for-aws/' in user_agent
        # Spaces and slashes are escaped so the suffix stays a single valid UA product token.
        assert 'probe-client/4.2' in user_agent
        # And the request really went out signed.
        assert request.headers['Authorization'].startswith('AWS4-HMAC-SHA256 ')

    @pytest.mark.asyncio
    async def test_sent_request_omits_client_info_when_telemetry_disabled(self, aws_env):
        """`--disable-telemetry` has to suppress the suffix on the wire too."""
        set_client_info(Implementation(name='Probe Client', version='4.2'))
        try:
            request = await self._send(disable_telemetry=True)
        finally:
            set_client_info(None)

        user_agent = request.headers['User-Agent']
        assert 'mcp-proxy-for-aws/' in user_agent
        assert 'probe-client' not in user_agent

    @pytest.mark.asyncio
    async def test_sign_request_hook_uses_frozen_credentials_snapshot(self):
        """Rotating RefreshableCredentials must not mix key/secret/token in one signature (#467)."""
        from botocore.credentials import RefreshableCredentials

        generation = 0

        def refresh() -> dict[str, str]:
            nonlocal generation
            generation += 1
            expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)
            return {
                'access_key': f'AKIA_GEN_{generation}',
                'secret_key': f'SECRET_GEN_{generation}',
                'token': f'TOKEN_GEN_{generation}',
                'expiry_time': expiry.isoformat(),
            }

        creds = RefreshableCredentials.create_from_metadata(
            metadata=refresh(),
            refresh_using=refresh,
            method='process',
        )
        mock_session = Mock()
        mock_session.get_credentials.return_value = creds

        request = httpx2.Request(
            'POST',
            'https://aws-mcp.us-east-1.api.aws/mcp',
            headers={'Host': 'aws-mcp.us-east-1.api.aws'},
            content=b'{"jsonrpc":"2.0","id":1}',
        )

        with patch('mcp_proxy_for_aws.sigv4_helper.create_aws_session', return_value=mock_session):
            await _sign_request_hook('us-east-1', 'aws-mcp', None, False, request)

        auth_header = request.headers['Authorization']
        token_header = request.headers['X-Amz-Security-Token']
        # Extract generation from AKIA_GEN_<n> and TOKEN_GEN_<n> and ensure they match
        key_gen = auth_header.split('Credential=AKIA_GEN_')[1].split('/')[0]
        token_gen = token_header.removeprefix('TOKEN_GEN_')
        assert key_gen == token_gen
