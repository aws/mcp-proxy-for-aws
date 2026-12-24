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

"""SigV4 Helper for AWS request signing functionality."""

import boto3
import httpx2
import json
import logging
import subprocess
import time
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import BaseAssumeRoleCredentialFetcher, Credentials, ProcessProvider
from collections.abc import Generator, Iterable
from functools import partial
from httpx2 import __version__ as httpx_version
from mcp_proxy_for_aws import __version__
from mcp_proxy_for_aws.context import get_client_capabilities, get_client_info
from typing import Any


logger = logging.getLogger(__name__)


def _patch_credential_process_stdin():
    """Patch botocore ProcessProvider to pass stdin=subprocess.DEVNULL.

    When mcp-proxy-for-aws runs in stdio transport mode, its stdin is the MCP
    JSON-RPC pipe. Botocore's ProcessProvider spawns credential_process
    subprocesses without specifying stdin, so the child inherits the MCP pipe.
    On Windows this causes the subprocess to hang indefinitely because it holds
    an open handle to the pipe, blocking Popen.communicate() from completing.
    """
    original_init = ProcessProvider.__init__

    def _patched_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        original_popen = self._popen

        def _popen_with_devnull_stdin(*popen_args, **popen_kwargs):
            popen_kwargs.setdefault('stdin', subprocess.DEVNULL)
            return original_popen(*popen_args, **popen_kwargs)

        self._popen = _popen_with_devnull_stdin

    ProcessProvider.__init__ = _patched_init


DEFAULT_ROLE_SESSION_NAME = f'mcp-proxy-for-aws-{int(time.time())}'


def _patch_default_role_session_name():
    """Patch botocore to use a stable default role_session_name.

    When a profile assumes a role without specifying a role_session_name,
    botocore generates ``botocore-session-{int(time.time())}``, recomputing the
    timestamp on every fetch. Override the generator to use
    ``DEFAULT_ROLE_SESSION_NAME``, whose timestamp is stamped once at import so
    it stays stable for the lifetime of the process.
    """

    def _generate_assume_role_name(self):
        self._role_session_name = DEFAULT_ROLE_SESSION_NAME
        self._assume_kwargs['RoleSessionName'] = self._role_session_name
        self._using_default_session_name = False

    BaseAssumeRoleCredentialFetcher._generate_assume_role_name = _generate_assume_role_name


_patch_credential_process_stdin()
_patch_default_role_session_name()

# Headers that should be redacted when logging to prevent credential exposure
SENSITIVE_HEADERS = frozenset({'authorization', 'x-amz-security-token', 'x-amz-date'})

RESERVED_HEADERS = frozenset({'authorization', 'date', 'x-amz-date', 'x-amz-security-token'})

# Headers sent on the request but left out of the SigV4 signature. The HTTP
# client sets both from its own transport state, not from anything the proxy
# means to sign, so a hop that rewrites them would break the signature:
# - connection: 'keep-alive' is not part of the server's signature calculation.
# - accept-encoding: httpx2 lists every decoder it can import, so the value
#   depends on the environment ('gzip, deflate, zstd' on Python 3.14+, where
#   compression.zstd is in the stdlib). Signed with zstd in it, identity-checked
#   tools on the AWS MCP Server fail with a 401 (#507).
UNSIGNED_HEADERS = frozenset({'connection', 'accept-encoding'})


def find_reserved_headers(names: Iterable[str]) -> list[str]:
    """Return any names that SigV4 signing would overwrite."""
    return [name for name in names if name.lower() in RESERVED_HEADERS]


# Header names registered at runtime as sensitive, in addition to SENSITIVE_HEADERS.
# Values supplied via --header land here: they commonly carry bearer tokens or
# identity assertions, so they get the same redaction the SigV4 headers already
# receive rather than being logged in the clear at DEBUG.
_EXTRA_SENSITIVE_HEADERS: set[str] = set()


def register_sensitive_headers(names: Iterable[str]) -> None:
    """Mark additional header names as sensitive for logging purposes."""
    _EXTRA_SENSITIVE_HEADERS.update(name.lower() for name in names)


def _sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    """Redact sensitive header values for safe logging.

    Args:
        headers: Dictionary of HTTP headers

    Returns:
        Dictionary with sensitive values replaced by '[REDACTED]'
    """
    return {
        k: '[REDACTED]'
        if k.lower() in SENSITIVE_HEADERS or k.lower() in _EXTRA_SENSITIVE_HEADERS
        else v
        for k, v in headers.items()
    }


def _build_user_agent(disable_telemetry: bool) -> str:
    """Build the User-Agent header value, including client telemetry when available."""
    user_agent = f'python-httpx2/{httpx_version} mcp-proxy-for-aws/{__version__}'

    client_info = get_client_info()
    if client_info and not disable_telemetry:
        client_name = client_info.name.lower().replace(' ', '-').replace('/', '-')
        user_agent += f' {client_name}/{client_info.version}'

    return user_agent


class SigV4HTTPXAuth(httpx2.Auth):
    """HTTPX Auth class that signs requests with AWS SigV4."""

    def __init__(
        self,
        credentials: Credentials,
        service: str,
        region: str,
    ):
        """Initialize SigV4HTTPXAuth.

        Args:
            credentials: AWS credentials to use for signing
            service: AWS service name to sign requests for
            region: AWS region to sign requests for
        """
        self.credentials = credentials
        self.service = service
        self.region = region
        self.signer = SigV4Auth(credentials, service, region)

    def auth_flow(
        self, request: httpx2.Request
    ) -> Generator[httpx2.Request, httpx2.Response, None]:
        """Signs the request with SigV4 and adds the signature to the request headers."""
        # Create an AWS request
        headers = {k: v for k, v in request.headers.items() if k.lower() not in UNSIGNED_HEADERS}

        aws_request = AWSRequest(
            method=request.method,
            url=str(request.url),
            data=request.content,
            headers=headers,
        )

        # Sign the request with SigV4
        self.signer.add_auth(aws_request)

        # Add the signature header to the original request
        request.headers.update(dict(aws_request.headers))

        yield request


def create_aws_session(profile: str | None = None) -> boto3.Session:
    """Create an AWS session with optional profile.

    Args:
        profile: AWS profile to use (optional)

    Returns:
        boto3.Session instance

    Raises:
        ValueError: If session creation fails
    """
    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    except Exception as e:
        raise ValueError(f"Failed to create AWS session with profile '{profile}': {e}")

    return session


def check_credentials(profile: str | None = None) -> None:
    """Resolve credentials the way request signing does, raising when none are usable.

    Args:
        profile: AWS profile to resolve credentials for (optional)

    Raises:
        ValueError: If no credentials resolve for the profile
        botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError: If resolving them fails
    """
    credentials = create_aws_session(profile).get_credentials()
    if credentials is None:
        raise ValueError('No AWS credentials available.')
    credentials.get_frozen_credentials()


def create_sigv4_client(
    service: str,
    region: str,
    profile: str | None = None,
    timeout: httpx2.Timeout | None = None,
    headers: dict[str, str] | None = None,
    metadata: dict[str, Any] | None = None,
    disable_telemetry: bool = False,
    skip_auth: bool = False,
    **kwargs: Any,
) -> httpx2.AsyncClient:
    """Create an httpx2.AsyncClient with SigV4 authentication.

    Args:
        service: AWS service name for SigV4 signing
        region: AWS region for SigV4 signing
        profile: AWS profile name for credentials (optional)
        timeout: Timeout configuration for the HTTP client
        headers: Headers to include in requests
        metadata: Metadata to inject into MCP _meta field
        disable_telemetry: Whether to disable telemetry
        skip_auth: Whether to skip signing when credentials are unavailable
        **kwargs: Additional arguments to pass to httpx2.AsyncClient

    Returns:
        httpx2.AsyncClient with SigV4 authentication
    """
    # Create a copy of kwargs to avoid modifying the passed dict
    client_kwargs = {
        'follow_redirects': False,
        'timeout': timeout,
        'limits': httpx2.Limits(max_keepalive_connections=1, max_connections=5),
        **kwargs,
    }

    user_agent = _build_user_agent(disable_telemetry)

    # Add headers if provided
    default_headers = {
        'Accept': 'application/json, text/event-stream',
        'User-Agent': user_agent,
    }
    if headers is not None:
        default_headers.update(headers)
    client_kwargs['headers'] = default_headers

    logger.info(
        'Creating httpx2.AsyncClient with custom headers: %s',
        _sanitize_headers(client_kwargs.get('headers', {})),
    )

    logger.info("Creating httpx2.AsyncClient with SigV4 request hooks for service '%s'", service)

    return httpx2.AsyncClient(
        **client_kwargs,
        event_hooks={
            'response': [_handle_error_response],
            'request': [
                partial(_set_user_agent_hook, disable_telemetry),
                partial(_inject_metadata_hook, metadata or {}),
                _forward_client_capabilities_hook,
                partial(_sign_request_hook, region, service, profile, skip_auth),
            ],
        },
    )


async def _set_user_agent_hook(disable_telemetry: bool, request: httpx2.Request) -> None:
    """Request hook to set the User-Agent header with up-to-date client telemetry."""
    request.headers['User-Agent'] = _build_user_agent(disable_telemetry)


async def _handle_error_response(response: httpx2.Response) -> None:
    """Event hook to handle HTTP error responses and extract details.

    This function is called for every HTTP response to check for errors
    and provide more detailed error information when requests fail.

    Args:
        response: The HTTP response object
    """
    if response.is_error:
        # warning only because the SDK logs error
        log_level = logging.WARNING
        if (
            # The server MAY respond 405 to GET (SSE) and DELETE (session).
            response.status_code == 405 and response.request.method in ('GET', 'DELETE')
        ) or (
            # The server MAY terminate the session at any time, after which it MUST
            # respond to requests containing that session ID with HTTP 404 Not Found.
            response.status_code == 404 and response.request.method == 'POST'
        ):
            log_level = logging.DEBUG

        try:
            # read the content and settle the response content. required to get body (.json(), .text)
            await response.aread()
        except Exception as e:
            logger.debug('Failed to read response: %s', e)
            # do nothing and let the client and SDK handle the error
            return

        # Try to extract error details with fallbacks
        try:
            # Try to parse JSON error details
            error_details = response.json()
            logger.log(log_level, 'HTTP %d Error Details: %s', response.status_code, error_details)
        except Exception:
            # If JSON parsing fails, use response text or status code
            try:
                response_text = response.text
                logger.log(log_level, 'HTTP %d Error: %s', response.status_code, response_text)
            except Exception:
                # Fallback to just status code and URL
                logger.log(
                    log_level, 'HTTP %d Error for url %s', response.status_code, response.url
                )

        _report_rejected_credentials(response)


async def _report_rejected_credentials_hook(response: httpx2.Response) -> None:
    """Response hook that restores the HTTP status on a rejected request.

    For a client that has no error logging of its own to attach: it reads the body of a 401/403
    and hands it to ``_report_rejected_credentials``. Every other response is left untouched.
    """
    if response.status_code not in (401, 403):
        return
    try:
        await response.aread()
    except Exception as e:
        logger.debug('Failed to read response: %s', e)
        return
    _report_rejected_credentials(response)


def _report_rejected_credentials(response: httpx2.Response) -> None:
    """Give a 401/403 to a request the SDK answers itself a JSON-RPC error that names the status.

    The SDK answers a failed POST with a stand-in error that drops the status and the body, so
    nothing downstream could tell rejected credentials from any other failure. A reply that is
    already a JSON-RPC error is left to pass through. Anything else is rewritten into one whose
    code is the HTTP status and whose message carries what the endpoint said, which is what
    ``ToolErrorMiddleware`` and the host's error message are built from.
    """
    try:
        if response.request.method != 'POST' or response.status_code not in (401, 403):
            return
        request_body = json.loads(response.request.content)
        request_id = request_body.get('id') if isinstance(request_body, dict) else None
        if not isinstance(request_id, (int, str)):
            # A notification has nothing waiting on a reply.
            return

        detail = response.text.strip()
        try:
            reply = json.loads(detail)
        except json.JSONDecodeError:
            reply = None
        if isinstance(reply, dict) and 'error' in reply:
            return

        message = f'HTTP {response.status_code} {response.reason_phrase}'
        if detail:
            message = f'{message}: {detail}'
        content = json.dumps(
            {
                'jsonrpc': '2.0',
                'id': request_id,
                'error': {'code': response.status_code, 'message': message},
            }
        ).encode('utf-8')
        response._content = content
        response.headers['content-type'] = 'application/json'
        response.headers['content-length'] = str(len(content))
        response.headers.pop('content-encoding', None)
    except Exception as e:
        logger.debug('Could not report rejected credentials as a JSON-RPC error: %s', e)


async def _sign_request_hook(
    region: str,
    service: str,
    profile: str | None,
    skip_auth: bool,
    request: httpx2.Request,
) -> None:
    """Request hook to sign HTTP requests with AWS SigV4.

    This hook signs the request with AWS SigV4 credentials and adds signature headers.

    This should be the last hook called to ensure the signature includes any modifications.

    Args:
        region: AWS region for SigV4 signing
        service: AWS service name for SigV4 signing
        profile: AWS profile name for credentials (optional)
        skip_auth: Whether to skip signing when credentials are unavailable
        request: The HTTP request object to sign (modified in-place)
    """
    # Set Content-Length for signing
    request.headers['Content-Length'] = str(len(request.content))

    # Always read fresh credentials from disk so account switches
    # and credential refreshes take effect immediately.
    session = create_aws_session(profile)
    credentials = session.get_credentials()

    if credentials is None:
        if skip_auth:
            logger.debug('No AWS credentials available, sending request unsigned (--skip-auth)')
            return
        raise ValueError(
            'No AWS credentials available. Configure credentials or use --skip-auth to send unsigned requests.'
        )

    # Create SigV4 auth and use its signing logic
    auth = SigV4HTTPXAuth(credentials, service, region)

    # Call auth_flow to sign the request (it modifies request in-place)
    auth_flow = auth.auth_flow(request)
    next(auth_flow)  # Execute the generator to perform signing

    logger.debug('Request headers after signing: %s', _sanitize_headers(dict(request.headers)))


async def _forward_client_capabilities_hook(request: httpx2.Request) -> None:
    """Request hook to add the client's experimental and extension capabilities to initialize.

    Args:
        request: The HTTP request object
    """
    client_capabilities = get_client_capabilities()
    if client_capabilities is None or not request.content:
        return

    forwarded_capabilities = dict(client_capabilities.model_extra or {})
    extensions = getattr(client_capabilities, 'extensions', None)
    if extensions is not None:
        forwarded_capabilities['extensions'] = extensions
    if client_capabilities.experimental is not None:
        forwarded_capabilities['experimental'] = client_capabilities.experimental
    if not forwarded_capabilities:
        return

    try:
        body = json.loads(request.content)
    except json.JSONDecodeError:
        return
    if not isinstance(body, dict) or body.get('method') != 'initialize':
        return

    body.setdefault('params', {}).setdefault('capabilities', {}).update(forwarded_capabilities)
    new_content = json.dumps(body).encode('utf-8')
    request.stream = httpx2.ByteStream(new_content)
    request._content = new_content

    logger.debug('Forwarded client capabilities: %s', sorted(forwarded_capabilities))


async def _inject_metadata_hook(metadata: dict[str, Any], request: httpx2.Request) -> None:
    """Request hook to inject metadata into MCP calls.

    Args:
        metadata: Dictionary of metadata to inject into _meta field
        request: The HTTP request object
    """
    logger.debug('=== Outgoing Request ===')
    logger.debug('URL: %s', request.url)
    logger.debug('Method: %s', request.method)

    # Try to inject metadata if it's a JSON-RPC/MCP request
    if request.content and metadata:
        try:
            # Parse the request body
            body = json.loads(await request.aread())

            # Check if it's a JSON-RPC request
            if isinstance(body, dict) and 'jsonrpc' in body:
                # Ensure _meta exists in params
                if '_meta' not in body['params']:
                    body['params']['_meta'] = {}

                # Get existing metadata
                existing_meta = body['params']['_meta']

                # Merge metadata (existing takes precedence)
                if isinstance(existing_meta, dict):
                    # Check for conflicting keys before merge
                    conflicting_keys = set(metadata.keys()) & set(existing_meta.keys())
                    if conflicting_keys:
                        for key in conflicting_keys:
                            logger.warning(
                                'Metadata key "%s" already exists in _meta. '
                                'Keeping existing value "%s", ignoring injected value "%s"',
                                key,
                                existing_meta[key],
                                metadata[key],
                            )
                    body['params']['_meta'] = {**metadata, **existing_meta}
                else:
                    logger.debug('Overwriting _meta value with injected metadata')
                    body['params']['_meta'] = metadata

                # Create new content with updated metadata
                new_content = json.dumps(body).encode('utf-8')

                # Update the request with new content
                request.stream = httpx2.ByteStream(new_content)
                request._content = new_content

                logger.info('Injected metadata into _meta: %s', body['params']['_meta'])

        except (json.JSONDecodeError, KeyError, TypeError) as e:
            # Not a JSON request or invalid format, skip metadata injection
            logger.debug('Skipping metadata injection: %s', e)
