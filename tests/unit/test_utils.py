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

"""Tests for utils module."""

import pytest
from fastmcp.client.transports import StreamableHttpTransport
from mcp_proxy_for_aws.utils import (
    create_transport_with_sigv4,
    determine_aws_region,
    determine_service_name,
    determine_signing_region,
    validate_endpoint_url,
)
from unittest.mock import MagicMock, patch


class TestValidateEndpointUrl:
    """Test cases for validate_endpoint_url function."""

    def test_https_url_passes(self):
        """HTTPS URLs should pass validation."""
        validate_endpoint_url('https://example.com/mcp')
        # No exception = pass

    def test_https_with_port_passes(self):
        """HTTPS URLs with explicit port should pass."""
        validate_endpoint_url('https://example.com:443/mcp')

    def test_https_aws_endpoints_pass(self):
        """HTTPS URLs for AWS endpoints should pass."""
        aws_endpoints = [
            'https://test-service.us-west-2.api.aws/mcp',
            'https://bedrock-agentcore.us-east-1.amazonaws.com',
            'https://gateway.bedrock-agentcore.us-west-2.amazonaws.com/mcp',
        ]
        for endpoint in aws_endpoints:
            validate_endpoint_url(endpoint)  # No exception = pass

    def test_http_remote_raises_error(self):
        """HTTP URLs for remote hosts should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('http://example.com/mcp')
        assert 'HTTP is not allowed' in str(exc_info.value)
        assert 'HTTPS' in str(exc_info.value)

    def test_http_remote_error_includes_url(self):
        """Error message should include the invalid URL."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('http://remote-server.example.com/mcp')
        assert 'remote-server.example.com' in str(exc_info.value)

    def test_http_localhost_allowed(self):
        """HTTP URLs for localhost should pass by default."""
        validate_endpoint_url('http://localhost:8080/mcp')
        validate_endpoint_url('http://127.0.0.1:8080/mcp')
        validate_endpoint_url('http://[::1]:8080/mcp')

    def test_http_localhost_without_port_allowed(self):
        """HTTP URLs for localhost without port should pass."""
        validate_endpoint_url('http://localhost/mcp')
        validate_endpoint_url('http://127.0.0.1/mcp')

    def test_http_localhost_disallowed_when_strict(self):
        """HTTP localhost should fail when allow_localhost_http=False."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('http://localhost:8080/mcp', allow_localhost_http=False)
        assert 'HTTP is not allowed' in str(exc_info.value)

    def test_missing_scheme_raises_error(self):
        """URLs without scheme should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('example.com/mcp')
        assert 'missing URL scheme' in str(exc_info.value)

    def test_unsupported_scheme_ftp_raises_error(self):
        """FTP scheme should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('ftp://example.com/mcp')
        assert 'unsupported scheme' in str(exc_info.value)
        assert 'ftp' in str(exc_info.value)

    def test_unsupported_scheme_file_raises_error(self):
        """File scheme should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('file:///path/to/file')
        assert 'unsupported scheme' in str(exc_info.value)
        assert 'file' in str(exc_info.value)

    def test_unsupported_scheme_ws_raises_error(self):
        """WebSocket scheme should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('ws://example.com/mcp')
        assert 'unsupported scheme' in str(exc_info.value)
        assert 'ws' in str(exc_info.value)

    def test_unsupported_scheme_wss_raises_error(self):
        """Secure WebSocket scheme should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            validate_endpoint_url('wss://example.com/mcp')
        assert 'unsupported scheme' in str(exc_info.value)
        assert 'wss' in str(exc_info.value)


class TestCreateTransportWithSigv4:
    """Test cases for create_transport_with_sigv4 function (line 129)."""

    def test_remote_http_endpoint_rejected(self):
        """Remote plaintext HTTP must be refused even when --service and --region are set.

        Regression test for the bypass where passing both service and region caused
        validate_endpoint_url to be skipped, allowing SigV4-signed credentials to be
        transmitted over an unencrypted connection.
        """
        from httpx2 import Timeout

        with pytest.raises(ValueError, match='HTTP is not allowed'):
            create_transport_with_sigv4(
                url='http://attacker.example/mcp',
                service='s3',
                region='us-east-1',
                metadata={},
                custom_timeout=Timeout(30.0),
            )

    def test_localhost_http_allowed(self):
        """Localhost http:// must still be accepted for local development."""
        from httpx2 import Timeout

        # Should not raise
        result = create_transport_with_sigv4(
            url='http://localhost:5000/mcp',
            service='s3',
            region='us-east-1',
            metadata={},
            custom_timeout=Timeout(30.0),
        )
        assert isinstance(result, StreamableHttpTransport)

    def test_remote_https_allowed(self):
        """Remote https:// endpoints must be accepted."""
        from httpx2 import Timeout

        # Should not raise
        result = create_transport_with_sigv4(
            url='https://my-service.us-east-1.api.aws/mcp',
            service='s3',
            region='us-east-1',
            metadata={},
            custom_timeout=Timeout(30.0),
        )
        assert isinstance(result, StreamableHttpTransport)

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_create_transport_with_sigv4(self, mock_create_sigv4_client):
        """Test creating StreamableHttpTransport with SigV4 authentication."""
        from httpx2 import Timeout

        mock_client = MagicMock()
        mock_create_sigv4_client.return_value = mock_client

        url = 'https://test-service.us-west-2.api.aws/mcp'
        service = 'test-service'
        profile = 'test-profile'
        region = 'us-east-1'
        metadata = {'AWS_REGION': 'us-west-2', 'CUSTOM_KEY': 'custom_value'}
        custom_timeout = Timeout(30.0)

        result = create_transport_with_sigv4(
            url, service, region, metadata, custom_timeout, profile
        )

        # Verify result is StreamableHttpTransport
        assert isinstance(result, StreamableHttpTransport)
        assert result.url == url

        # Test that the httpx_client_factory calls create_sigv4_client correctly
        if hasattr(result, 'httpx_client_factory') and result.httpx_client_factory:
            factory = result.httpx_client_factory
            test_kwargs = {'headers': {'test': 'header'}, 'timeout': Timeout(30.0), 'auth': None}
            factory(**test_kwargs)

            mock_create_sigv4_client.assert_called_once_with(
                service=service,
                region=region,
                profile=profile,
                headers={'test': 'header'},
                timeout=custom_timeout,
                auth=None,
                metadata=metadata,
                disable_telemetry=False,
                skip_auth=False,
            )
        else:
            assert result is not None

    @pytest.mark.parametrize('disable_telemetry', [True, False])
    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_create_transport_with_sigv4_forwards_disable_telemetry(
        self, mock_create_sigv4_client, disable_telemetry
    ):
        """The telemetry switch must reach the client that builds the User-Agent."""
        from httpx2 import Timeout

        result = create_transport_with_sigv4(
            'https://test-service.us-west-2.api.aws/mcp',
            'test-service',
            'us-west-2',
            {},
            Timeout(30.0),
            disable_telemetry=disable_telemetry,
        )

        factory = result.httpx_client_factory
        assert factory is not None
        factory(headers=None, timeout=None, auth=None)

        assert mock_create_sigv4_client.call_args.kwargs['disable_telemetry'] is disable_telemetry

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_create_transport_with_sigv4_no_profile(self, mock_create_sigv4_client):
        """Test creating transport without profile."""
        from httpx2 import Timeout

        url = 'https://test-service.us-west-2.api.aws/mcp'
        service = 'test-service'
        region = 'test-region'
        metadata = {'AWS_REGION': 'test-forwarding-region'}
        custom_timeout = Timeout(60.0)

        result = create_transport_with_sigv4(url, service, region, metadata, custom_timeout)

        # Test that the httpx_client_factory calls create_sigv4_client correctly
        if hasattr(result, 'httpx_client_factory') and result.httpx_client_factory:
            factory = result.httpx_client_factory
            factory(headers=None, timeout=None, auth=None)

            mock_create_sigv4_client.assert_called_once_with(
                service=service,
                region=region,
                profile=None,
                headers=None,
                timeout=custom_timeout,
                auth=None,
                metadata=metadata,
                disable_telemetry=False,
                skip_auth=False,
            )
        else:
            assert result is not None

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_create_transport_with_sigv4_kwargs_passthrough(self, mock_create_sigv4_client):
        """Test that kwargs are passed through to create_sigv4_client."""
        from httpx2 import Timeout

        url = 'https://test-service.us-west-2.api.aws/mcp'
        service = 'test-service'
        region = 'test-region'
        metadata = {'AWS_REGION': 'test-region'}
        custom_timeout = Timeout(60.0)

        result = create_transport_with_sigv4(url, service, region, metadata, custom_timeout)

        assert hasattr(result, 'httpx_client_factory')
        factory = result.httpx_client_factory
        assert factory is not None
        factory(headers=None, timeout=None, auth=None, follow_redirects=True)  # type: ignore[call-arg]

        mock_create_sigv4_client.assert_called_once_with(
            service=service,
            region=region,
            profile=None,
            headers=None,
            timeout=custom_timeout,
            auth=None,
            metadata=metadata,
            disable_telemetry=False,
            skip_auth=False,
            follow_redirects=True,
        )


class TestValidateRequiredArgs:
    """Test cases for validate_service_name function."""

    def test_validate_service_name_with_service(self):
        """Test validation when service is provided."""
        endpoint = 'https://test-service.us-west-2.api.aws'
        service = 'custom-service'

        result = determine_service_name(endpoint, service)

        assert result == service

    def test_validate_service_name_without_service_success(self):
        """Test validation when service is not provided but can be parsed."""
        endpoint = 'https://test-service.us-west-2.api.aws'
        expected_service = 'test-service'

        result = determine_service_name(endpoint)

        assert result == expected_service

    def test_validate_service_name_service_parsing_with_dash(self):
        """Test parsing service from endpoint with dash in service name."""
        endpoint = 'https://my-service.us-west-2.api.aws'
        result = determine_service_name(endpoint)
        assert result == 'my-service'

    def test_validate_service_name_service_parsing_with_dot(self):
        """Test parsing service from endpoint with dot in hostname."""
        endpoint = 'https://service.subdomain.us-west-2.api.aws'
        result = determine_service_name(endpoint)
        assert result == 'service'

    def test_validate_service_name_bedrock_agentcore(self):
        """Test parsing service name for bedrock-agentcore endpoints."""
        # Test various bedrock-agentcore endpoint formats
        test_cases = [
            'https://my-agent.gateway.bedrock-agentcore.us-west-2.amazonaws.com',  # Clean gateway
            'https://bedrock-agentcore.us-east-1.amazonaws.com',  # Clean runtime
            'https://bedrock-agentcore.us-east-1.amazonaws.com/runtimes/arn%3Aaws%3Abedrock-agentcore%3Aus-east-1%3A216123456714%3Aruntime%2Fhosted_agent_99wdf-hYKYrgAHVr/invocations',
            'https://gateway-quick-start-242206-rsdehprct2.gateway.bedrock-agentcore.eu-central-1.amazonaws.com/mcp',
            # China Regions: without the amazonaws.com.cn case the gateway falls through to the
            # first hostname segment and is signed for the wrong service.
            'https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/arn%3Aaws-cn%3Abedrock-agentcore%3Acn-north-1%3A111122223333%3Aruntime%2Fagent-abc/invocations',
            'https://my-gateway-abc123.gateway.bedrock-agentcore.cn-northwest-1.amazonaws.com.cn/mcp',
        ]

        for endpoint in test_cases:
            result = determine_service_name(endpoint)
            assert result == 'bedrock-agentcore', f'Failed for endpoint: {endpoint}'

    def test_validate_service_name_lambda_web_function(self):
        """Test parsing service name for Lambda Web Function endpoints."""
        test_cases = [
            'https://bcdfghjklmnpqrst.b7t.lambda-web.ap-northeast-3.on.aws',
            'https://bcdfghjklmnpqrst.b7t.lambda-web.ap-northeast-3.on.aws/mcp',
        ]

        for endpoint in test_cases:
            result = determine_service_name(endpoint)
            assert result == 'lambda', f'Failed for endpoint: {endpoint}'

    def test_validate_service_name_service_parsing_simple_hostname(self):
        """Test parsing service from simple hostname."""
        endpoint = 'https://myservice'
        result = determine_service_name(endpoint)
        assert result == 'myservice'

    def test_validate_service_name_without_service_failure(self):
        """Test validation when service cannot be determined."""
        endpoint = 'https://'

        with pytest.raises(ValueError) as exc_info:
            determine_service_name(endpoint)

        assert 'Could not determine AWS service name' in str(exc_info.value)
        assert endpoint in str(exc_info.value)
        assert '--service argument' in str(exc_info.value)

    def test_validate_service_name_invalid_url_failure(self):
        """Test validation with invalid URL raises scheme validation error."""
        endpoint = 'not-a-url'

        with pytest.raises(ValueError) as exc_info:
            determine_service_name(endpoint)

        # URL validation now catches this first with a scheme error
        assert 'missing URL scheme' in str(exc_info.value)
        assert endpoint in str(exc_info.value)


class TestDetermineSigningRegion:
    """Test cases for determine_signing_region function."""

    @patch('os.getenv')
    def test_determine_region_with_region(self, mock_getenv):
        """Test determination when region is provided."""
        endpoint = 'https://mcp.us-east-1.api.aws/mcp'
        region = 'custom-region'

        result = determine_signing_region(endpoint, region)

        assert result == region
        # Environment variable should not be checked when region is provided
        mock_getenv.assert_not_called()

    @patch('os.getenv')
    def test_determine_region_without_region_success(self, mock_getenv):
        """Test determination when region is not provided but can be parsed."""
        endpoint = 'https://mcp.us-east-1.api.aws/mcp'
        expected_region = 'us-east-1'
        mock_getenv.return_value = None

        result = determine_signing_region(endpoint, None)

        assert result == expected_region
        # Environment variable should not be checked when region can be parsed from endpoint

    @patch('os.getenv')
    def test_determine_region_with_complex_service_name(self, mock_getenv):
        """Test parsing region from endpoint with complex service name."""
        endpoint = 'https://eks-mcp-beta.us-west-2.api.aws/mcp'
        expected_region = 'us-west-2'
        mock_getenv.return_value = None

        result = determine_signing_region(endpoint, None)

        assert result == expected_region
        # Environment variable should not be checked when region can be parsed from endpoint

    @pytest.mark.parametrize(
        'endpoint, expected_region',
        [
            (
                'https://bedrock-agentcore.cn-north-1.amazonaws.com.cn/runtimes/arn%3Aaws-cn%3Abedrock-agentcore%3Acn-north-1%3A111122223333%3Aruntime%2Fagent-abc/invocations',
                'cn-north-1',
            ),
            (
                'https://my-gateway-abc123.gateway.bedrock-agentcore.cn-northwest-1.amazonaws.com.cn/mcp',
                'cn-northwest-1',
            ),
        ],
    )
    @patch('os.getenv')
    def test_determine_region_from_china_bedrock_agentcore_endpoint(
        self, mock_getenv, endpoint, expected_region
    ):
        """The signing region is parsed from China Regions (amazonaws.com.cn) endpoints."""
        result = determine_signing_region(endpoint, None)

        assert result == expected_region
        mock_getenv.assert_not_called()

    @patch('os.getenv')
    def test_determine_region_from_lambda_web_function_endpoint(self, mock_getenv):
        """Test parsing region from a Lambda Web Function endpoint."""
        endpoint = 'https://bcdfghjklmnpqrst.b7t.lambda-web.ap-northeast-3.on.aws/mcp'

        result = determine_signing_region(endpoint, None)

        assert result == 'ap-northeast-3'
        mock_getenv.assert_not_called()

    @patch('os.getenv')
    def test_determine_region_not_parsed_from_lambda_web_function_global_endpoint(
        self, mock_getenv
    ):
        """MultiRegion Lambda Web Function endpoints sign with SigV4a, so no region is parsed."""
        endpoint = 'https://bcdfghjklmn.lambda-web.global.on.aws/mcp'
        mock_getenv.return_value = None

        with pytest.raises(ValueError) as exc_info:
            determine_signing_region(endpoint, None)

        assert 'Could not determine AWS region' in str(exc_info.value)

    @patch('os.getenv')
    def test_determine_region_without_region_failure(self, mock_getenv):
        """Test determination when region cannot be determined."""
        endpoint = 'https://service.example.com'
        mock_getenv.return_value = None

        with pytest.raises(ValueError) as exc_info:
            determine_signing_region(endpoint, None)

        assert 'Could not determine AWS region' in str(exc_info.value)
        assert endpoint in str(exc_info.value)
        assert '--region argument' in str(exc_info.value)
        mock_getenv.assert_called_once_with('AWS_REGION')

    @patch('os.getenv')
    def test_determine_region_from_environment(self, mock_getenv):
        """Test determination from environment variable when endpoint doesn't contain region."""
        # Arrange
        endpoint = 'https://test-service.example.com'
        mock_getenv.return_value = 'us-west-1'

        # Act
        result = determine_signing_region(endpoint, None)

        # Assert
        assert result == 'us-west-1'
        mock_getenv.assert_called_once_with('AWS_REGION')


class TestDetermineRegion:
    """Test cases for determine_aws_region function."""

    @patch('mcp_proxy_for_aws.utils.create_aws_session')
    def test_profile_region_wins_over_endpoint(self, mock_create_session):
        """The AWS configuration chain takes precedence over the endpoint region."""
        mock_create_session.return_value.region_name = 'sa-east-1'

        result = determine_aws_region('https://mcp.eu-central-1.api.aws/mcp', 'my-profile')

        assert result == 'sa-east-1'
        mock_create_session.assert_called_once_with('my-profile')

    @patch.dict('os.environ', {'AWS_REGION': 'ap-south-1'})
    @patch('mcp_proxy_for_aws.utils.create_aws_session')
    def test_environment_region_wins_over_endpoint(self, mock_create_session):
        """AWS_REGION takes precedence over the endpoint region."""
        mock_create_session.return_value.region_name = None

        result = determine_aws_region('https://mcp.eu-central-1.api.aws/mcp')

        assert result == 'ap-south-1'

    @patch.dict('os.environ', {}, clear=True)
    @patch('mcp_proxy_for_aws.utils.create_aws_session')
    def test_falls_back_to_endpoint_region(self, mock_create_session):
        """Endpoint region is used when no region is configured."""
        mock_create_session.return_value.region_name = None

        result = determine_aws_region('https://mcp.eu-central-1.api.aws/mcp')

        assert result == 'eu-central-1'
        mock_create_session.assert_called_once_with(None)

    @patch.dict('os.environ', {}, clear=True)
    @patch('mcp_proxy_for_aws.utils.create_aws_session')
    def test_failure_when_region_undeterminable(self, mock_create_session):
        """Raises when neither configuration nor endpoint yields a region."""
        mock_create_session.return_value.region_name = None
        endpoint = 'https://service.example.com'

        with pytest.raises(ValueError) as exc_info:
            determine_aws_region(endpoint)

        assert 'Could not determine AWS region' in str(exc_info.value)


class TestCreateTransportWithCustomHeaders:
    """Test cases for the headers parameter of create_transport_with_sigv4."""

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_caller_headers_merged_into_client(self, mock_create_sigv4_client):
        """Test caller headers are merged with the transport's own headers."""
        from httpx2 import Timeout

        mock_create_sigv4_client.return_value = MagicMock()

        result = create_transport_with_sigv4(
            'https://test-service.us-west-2.api.aws/mcp',
            'test-service',
            'us-east-1',
            {},
            Timeout(30.0),
            extra_headers={'x-tenant': 'acme'},
        )

        assert result.httpx_client_factory is not None
        result.httpx_client_factory(
            headers={'accept': 'application/json'}, timeout=Timeout(30.0), auth=None
        )

        passed = mock_create_sigv4_client.call_args.kwargs['headers']
        assert passed == {'accept': 'application/json', 'x-tenant': 'acme'}

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_caller_headers_take_precedence(self, mock_create_sigv4_client):
        """Test a caller header overrides the same transport header."""
        from httpx2 import Timeout

        mock_create_sigv4_client.return_value = MagicMock()

        result = create_transport_with_sigv4(
            'https://test-service.us-west-2.api.aws/mcp',
            'test-service',
            'us-east-1',
            {},
            Timeout(30.0),
            extra_headers={'x-tenant': 'override'},
        )

        assert result.httpx_client_factory is not None
        result.httpx_client_factory(
            headers={'x-tenant': 'original'}, timeout=Timeout(30.0), auth=None
        )

        assert mock_create_sigv4_client.call_args.kwargs['headers']['x-tenant'] == 'override'

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_caller_headers_registered_as_sensitive(self, mock_create_sigv4_client):
        """Test caller header names are redacted from logs."""
        from httpx2 import Timeout
        from mcp_proxy_for_aws.sigv4_helper import _sanitize_headers

        mock_create_sigv4_client.return_value = MagicMock()

        create_transport_with_sigv4(
            'https://test-service.us-west-2.api.aws/mcp',
            'test-service',
            'us-east-1',
            {},
            Timeout(30.0),
            extra_headers={'x-identity-assertion': 'a.jwt.value'},
        )

        assert _sanitize_headers({'x-identity-assertion': 'a.jwt.value'}) == {
            'x-identity-assertion': '[REDACTED]'
        }

    @patch('mcp_proxy_for_aws.utils.create_sigv4_client')
    def test_no_caller_headers_leaves_transport_headers_untouched(self, mock_create_sigv4_client):
        """Test omitting headers does not alter what the transport passes through."""
        from httpx2 import Timeout

        mock_create_sigv4_client.return_value = MagicMock()

        result = create_transport_with_sigv4(
            'https://test-service.us-west-2.api.aws/mcp',
            'test-service',
            'us-east-1',
            {},
            Timeout(30.0),
        )

        assert result.httpx_client_factory is not None
        result.httpx_client_factory(
            headers={'accept': 'application/json'}, timeout=Timeout(30.0), auth=None
        )

        assert mock_create_sigv4_client.call_args.kwargs['headers'] == {
            'accept': 'application/json'
        }


class TestCreateTransportReservedHeaders:
    """Library callers get the same reserved-header guarantee as the CLI."""

    @pytest.mark.parametrize(
        'name',
        ['authorization', 'Authorization', 'date', 'x-amz-date', 'x-amz-security-token'],
    )
    def test_reserved_header_raises(self, name):
        """Test a header SigV4 rewrites is rejected rather than silently discarded."""
        from httpx2 import Timeout

        with pytest.raises(ValueError, match='set by SigV4 signing'):
            create_transport_with_sigv4(
                'https://test.example.com/mcp',
                'lambda',
                'us-east-1',
                {},
                Timeout(30),
                extra_headers={name: 'value'},
            )

    def test_non_reserved_header_allowed(self):
        """Test an ordinary header is accepted."""
        from httpx2 import Timeout

        result = create_transport_with_sigv4(
            'https://test.example.com/mcp',
            'lambda',
            'us-east-1',
            {},
            Timeout(30),
            extra_headers={'x-tenant-id': 'acme'},
        )

        assert result is not None
