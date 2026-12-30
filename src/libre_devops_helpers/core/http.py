"""HTTP client for Microsoft APIs: bearer auth, bounded retries, Retry-After, paging.

Built on requests. Retries are decided on the HTTP status code (408, 429, 5xx) and on
connection errors or timeouts, never on the wording of an error message. The bearer
token is only ever sent to the client's own https host, and redirects are not followed.
Nearly every POST this package makes is a read-only query or a token request, so retrying
one is safe. One that would do a thing twice if it were sent twice (adding a comment,
creating a task) says so with ``idempotent=False``, and is sent again only when the
service says it did not take it. A 401 is retried once with a fresh token, when the token
source can drop the one it cached (``core.auth.BearerToken``).
"""

from __future__ import annotations

import email.utils
import ipaddress
import json
import logging
import random
import re
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any, Self
from urllib.parse import SplitResult, quote, urlencode, urlsplit

import requests

from libre_devops_helpers import __version__
from libre_devops_helpers.core import brand, network
from libre_devops_helpers.core.errors import ApiError

log = logging.getLogger(__name__)
# A retry's jitter need not be unpredictable, but the system's random source costs nothing
# here, and is the one a security scanner expects wherever random numbers are drawn.
_JITTER = random.SystemRandom()

RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
# The one status that says a request was not taken, so that even one which is not
# idempotent can be sent again.
NOT_TAKEN_STATUSES = frozenset({429})
USER_AGENT = f"{brand.COMMAND}/{__version__}"
# Signs one request: (method, URL, the headers it goes with, its body) -> the headers that
# sign it, for an API that takes a signature of each request where others take a token.
Signer = Callable[[str, str, Mapping[str, str], bytes], Mapping[str, str]]


class ApiClient:
    """JSON client for one API base URL, usually authenticated with a bearer token.

    ``token`` is called before every request, so a caching provider can refresh a token
    close to expiry. If it also has a ``refresh()`` method, a 401 answer drops the cached
    token and the request is sent once more with a new one: that covers a token revoked
    or expired early. Tokens go in the Authorization header only and are never logged.
    With ``token=None`` no Authorization header is sent; only then may ``allow_http``
    permit a plain http base URL on a loopback or link-local host, which is what the
    managed identity endpoints use.

    An API that takes a signature of each request where others take a token (AWS) gives a
    ``signer`` instead: it is called for every attempt, with the request as it is about to
    be sent, and the headers it returns go with it. Such a request gives its body as
    ``content``, so that the bytes signed are the bytes sent.

    The proxy and certificates follow ``core.network``: ``network_settings`` when given,
    else the process's own (``network.configure``).
    """

    def __init__(
        self,
        base_url: str,
        token: Callable[[], str] | None,
        *,
        name: str = "API",
        session: requests.Session | None = None,
        verify: bool | str = True,
        timeout: float = 30.0,
        max_attempts: int = 4,
        backoff: float = 1.0,
        max_backoff: float = 30.0,
        max_retry_after: float = 120.0,
        sleep: Callable[[float], None] = time.sleep,
        allow_http: bool = False,
        auth_scheme: str = "Bearer",
        signer: Signer | None = None,
        network_settings: network.NetworkSettings | None = None,
        error_hints: Mapping[str, str] | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if not parts.netloc or parts.scheme not in {"https", "http"}:
            raise ValueError(f"base_url must be an https URL, got {base_url!r}")
        if parts.scheme == "http" and not (
            allow_http and token is None and _is_local(parts.hostname or "")
        ):
            raise ValueError(f"base_url must be an https URL, got {base_url!r}")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self.name = name
        self.base_url = base_url.rstrip("/")
        self._origin = _origin(parts)
        self._token = token
        # "Bearer" for tokens; "Basic" when ``token`` returns base64 "user:password".
        self._auth_scheme = auth_scheme
        self._signer = signer
        refresh = getattr(token, "refresh", None)
        self._refresh_token: Callable[[], None] | None = refresh if callable(refresh) else None
        self._session = session or requests.Session()
        self._owns_session = session is None
        if self._owns_session:
            # Proxies and certificates follow core.network's rules, not requests' own
            # reading of the environment, so they are the same for every call.
            self._session.trust_env = False
        # True means the combined bundle core.network resolves (the public roots, the OS
        # store and the config's ca_bundle); a path means that bundle exactly.
        self._verify = verify
        self._network = network_settings
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._backoff = backoff
        self._max_backoff = max_backoff
        self._max_retry_after = max_retry_after
        self._sleep = sleep
        # What to tell a person about an error code this API is known to give.
        self._error_hints = dict(error_hints or {})

    def ensure_token(self) -> None:
        """Get the token now, in this thread.

        Call it on the main thread before fanning requests out to workers, so that a
        credential which has to ask someone to sign in again asks there.
        """
        if self._token is not None:
            self._token()

    def close(self) -> None:
        """Close the underlying session if this client created it."""
        if self._owns_session:
            self._session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def url(self, path: str, params: Mapping[str, str] | None = None) -> str:
        """Absolute URL for ``path`` with ``params`` percent-encoded.

        ``path`` may be a full URL (an ``@odata.nextLink``); it must use this client's
        scheme, host and port, so a token never travels anywhere else. The scheme's own port
        is the same as none: Resource Manager's next links name ``:443``.
        """
        if "://" in path:
            parts = urlsplit(path)
            if parts.username is not None or _origin(parts) != self._origin:
                raise ApiError(
                    f"{self.name}: refusing to send a token to {parts.scheme}://{parts.netloc}"
                )
            url = path
        else:
            url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params, quote_via=quote)
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        form: Mapping[str, str] | None = None,
        content: bytes | None = None,
        allow_empty: bool = False,
        idempotent: bool = True,
    ) -> dict[str, Any]:
        """Send one request and return the JSON object it responds with.

        The body is ``json_body`` as JSON, ``form`` as form fields, or ``content`` as it
        is (a zip, say), whose ``Content-Type`` the caller gives in ``headers``.
        ``allow_empty`` accepts a success with no body (some actions answer 200 or 204
        with nothing), returning ``{}`` for it. ``idempotent`` is False for a request that
        would do a thing twice if it were sent twice: it is sent again only after a 429
        (or a 401, with a new token), which say it was not taken, and never after a
        timeout, a dropped connection or a 5xx, when it may have been.
        """
        if sum(body is not None for body in (json_body, form, content)) > 1:
            raise ValueError("give a request one body: json_body, form or content")
        if self._signer is not None and (json_body is not None or form is not None):
            raise ValueError("give a signed request its body as content")
        url = self.url(path, params)
        response = self._send(
            method,
            url,
            headers,
            json_body=json_body,
            form=form,
            content=content,
            idempotent=idempotent,
        )
        if allow_empty and not response.content.strip():
            return {}
        try:
            body = response.json()
        except ValueError:
            raise ApiError(
                f"{self.name}: {method} {_path(url)} did not return JSON",
                status=response.status_code,
            ) from None
        if not isinstance(body, dict):
            raise ApiError(f"{self.name}: {method} {_path(url)} did not return a JSON object")
        return body

    def get(
        self,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """GET ``path`` and return the JSON object it responds with."""
        return self.request("GET", path, params=params, headers=headers)

    def get_list(
        self,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> list[Any]:
        """GET ``path`` and return the JSON array it responds with, for the few APIs that
        answer with a bare list."""
        url = self.url(path, params)
        response = self._send("GET", url, headers)
        try:
            body = response.json()
        except ValueError:
            raise ApiError(
                f"{self.name}: GET {_path(url)} did not return JSON",
                status=response.status_code,
            ) from None
        if not isinstance(body, list):
            raise ApiError(f"{self.name}: GET {_path(url)} did not return a JSON array")
        return body

    def get_text(
        self,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> str:
        """GET ``path`` and return its body as text, for the few APIs that answer in text."""
        response = self._send("GET", self.url(path, params), headers)
        return response.text

    def post(
        self,
        path: str,
        body: Any,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """POST ``body`` as JSON to ``path`` and return the JSON object it responds with."""
        return self.request("POST", path, params=params, headers=headers, json_body=body)

    def get_all(
        self,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        next_link: str = "@odata.nextLink",
    ) -> Iterator[dict[str, Any]]:
        """Yield every item of a paged collection, following ``next_link``.

        Graph and Defender use ``@odata.nextLink``; Azure Resource Manager and Key Vault
        use ``nextLink``. Pages are fetched only as items are consumed.
        """
        page = self.get(path, params=params, headers=headers)
        while True:
            items = page.get("value")
            if not isinstance(items, list):
                raise ApiError(f"{self.name}: response has no 'value' array")
            yield from (item for item in items if isinstance(item, dict))
            link = page.get(next_link)
            if not isinstance(link, str) or not link:
                return
            page = self.get(link, headers=headers)

    def _send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        *,
        json_body: Any = None,
        form: Mapping[str, str] | None = None,
        content: bytes | None = None,
        idempotent: bool = True,
    ) -> requests.Response:
        attempt = 0
        refreshed = False
        retried = RETRY_STATUSES if idempotent else NOT_TAKEN_STATUSES
        while True:
            attempt += 1
            request_headers = self._headers(method, url, headers, content)
            try:
                response = self._session.request(
                    method,
                    url,
                    headers=request_headers,
                    json=json_body,
                    data=content if content is not None else form,
                    timeout=self._timeout,
                    verify=self._verify_with(),
                    proxies=network.requests_proxies(url, self._network),
                    allow_redirects=False,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                if not idempotent:
                    raise _unsure(self.name, method, url, exc) from None
                if attempt >= self._max_attempts:
                    raise ApiError(
                        f"{self.name}: {method} {_path(url)} failed after {attempt} attempts: "
                        f"{type(exc).__name__}"
                    ) from None
                self._wait(attempt, None, type(exc).__name__)
                continue
            except requests.RequestException as exc:
                raise ApiError(f"{self.name}: {method} {_path(url)} failed: {exc}") from None

            if 200 <= response.status_code < 300:
                return response
            if response.status_code == 401 and self._refresh_token and not refreshed:
                # Once only: a second 401 means the token is not the problem.
                refreshed = True
                attempt -= 1
                log.info("%s: HTTP 401, retrying once with a new token", self.name)
                self._refresh_token()
                continue
            if response.status_code in retried and attempt < self._max_attempts:
                self._wait(attempt, retry_after_seconds(response), f"HTTP {response.status_code}")
                continue
            raise error_from_response(self.name, response, self._error_hints)

    def _headers(
        self, method: str, url: str, headers: Mapping[str, str] | None, content: bytes | None
    ) -> dict[str, str]:
        """One attempt's headers: this client's own, the caller's, then how it signs in. A
        token is asked for, and a signature made, afresh for each attempt, since either can
        go out of date while a retry waits."""
        request_headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if self._token is not None:
            request_headers["Authorization"] = f"{self._auth_scheme} {self._token()}"
        request_headers.update(headers or {})
        if self._signer is not None:
            request_headers.update(self._signer(method, url, request_headers, content or b""))
        return request_headers

    def _verify_with(self) -> bool | str:
        """What requests verifies against: the resolved bundle, or what was asked for."""
        return network.ca_bundle(self._network).path if self._verify is True else self._verify

    def _wait(self, attempt: int, retry_after: float | None, reason: str) -> None:
        # A server-directed Retry-After wins over the backoff (retrying earlier just
        # throttles again), capped so a broken server cannot stall the run.
        if retry_after is not None:
            delay = min(self._max_retry_after, retry_after)
        else:
            delay = min(self._max_backoff, self._backoff * 2 ** (attempt - 1))
            # Jitter, so clients that failed together do not retry together.
            delay += _JITTER.uniform(0, self._backoff / 2)
        log.warning(
            "%s: %s on attempt %d of %d, retrying in %.1fs",
            self.name,
            reason,
            attempt,
            self._max_attempts,
            delay,
        )
        self._sleep(delay)


def _unsure(name: str, method: str, url: str, exc: Exception) -> ApiError:
    """The error for a request that is not idempotent and got no answer: it is not sent
    again, because it may have been taken."""
    return ApiError(
        f"{name}: {method} {_path(url)} failed: {type(exc).__name__}",
        hint="it was not sent again, in case it was taken: look before repeating it",
    )


def retry_after_seconds(response: requests.Response) -> float | None:
    """Seconds requested by a Retry-After header (delta-seconds or HTTP date), else None."""
    value = response.headers.get("Retry-After", "").strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())


# Where a service puts a request's id when its error body does not: Graph, Azure, AWS.
_REQUEST_ID_HEADERS = ("request-id", "x-ms-request-id", "x-amzn-requestid")
# Where AWS's APIs with a path for each operation name an error: the body only says why.
_AWS_ERROR_TYPE = "x-amzn-ErrorType"


def error_from_response(
    name: str, response: requests.Response, hints: Mapping[str, str] | None = None
) -> ApiError:
    """Build an ApiError from a failed response, using the service's error body when present.

    ``hints`` gives the hint for an error code the API is known to give, or for a status
    (``"HTTP 401"``) when its errors carry no code, before the general ones.
    """
    try:
        body = response.json()
    except ValueError:
        body = None
    code, message, request_id = _error_fields(body)
    if code is None and _AWS_ERROR_TYPE in response.headers:
        code, message = _aws_header_fields(response.headers[_AWS_ERROR_TYPE], body)
    request_id = request_id or next(
        (response.headers[name] for name in _REQUEST_ID_HEADERS if name in response.headers), None
    )

    status = response.status_code
    detail = _readable(message) if message else ""
    text = f"{name}: HTTP {status}"
    if code:
        text += f" {code}"
    text += f": {detail or response.reason or 'request failed'}"
    if request_id:
        text += f" (request-id {request_id})"
    challenge = response.headers.get("WWW-Authenticate", "").lower()
    if status == 401 and "insufficient_claims" in challenge:
        # Continuous access evaluation: the token was revoked, or a policy changed.
        hint: str | None = (
            "the service revoked the token or wants a sign-in that meets a Conditional "
            "Access policy (a claims challenge); sign in again"
        )
    else:
        known = hints or {}
        hint = (known.get(code) if code else None) or known.get(f"HTTP {status}")
        hint = hint or _hint(status, text.lower())
    return ApiError(text, status=status, code=code, request_id=request_id, hint=hint)


def _error_fields(body: object) -> tuple[str | None, str | None, str | None]:
    """(code, message, request id) from an error body, in the shapes services send.

    Graph, Defender, ARM and Key Vault send ``{"error": {"code", "message"}}``, Google
    ``{"error": {"code": 403, "status", "message"}}``, whose status is its code, and
    ServiceNow ``{"error": {"message", "detail"}}``, whose detail is added; the Entra
    token endpoint ``{"error": "<code>", "error_description": "..."}``; Jira
    ``{"errorMessages": [...], "errors": {"<field>": "..."}}``, and Confluence
    ``{"errors": [{"title", "detail"}]}``; AWS one of two (``_aws_fields``).
    Kusto and Log Analytics nest the specific reason in ``innererror``, which is taken
    instead (``_kusto_fields``).
    """
    if not isinstance(body, dict):
        return None, None, None
    error = body.get("error")
    if isinstance(error, dict) and isinstance(error.get("innererror"), dict):
        return _kusto_fields(error)
    if isinstance(error, dict):
        # Google gives the HTTP status's number as the code, and names the error in status.
        named = error.get("code") if isinstance(error.get("code"), str) else error.get("status")
        code = named if isinstance(named, str) else None
        message = error.get("message") if isinstance(error.get("message"), str) else None
        detail = error.get("detail")
        if message and isinstance(detail, str) and detail.strip() not in ("", message):
            # ServiceNow's message is general ("Operation Failed"); its detail says why.
            message = f"{message}: {detail.strip()}"
        inner = error.get("innerError")
        found = inner.get("request-id") if isinstance(inner, dict) else None
        return code, message, found if isinstance(found, str) else None
    if isinstance(error, str):
        description = body.get("error_description")
        # The first line carries the AADSTS code and the reason; the rest is trace ids.
        text = description.strip().splitlines()[0] if isinstance(description, str) else ""
        return error, text or None, None
    return _aws_fields(body) or (None, _atlassian_message(body), None)


def _aws_fields(body: Mapping[str, Any]) -> tuple[str | None, str | None, str | None] | None:
    """(code, message, request id) from an AWS error body, or None when it is not one.

    The older APIs (STS, IAM) send ``{"Error": {"Code", "Message"}, "RequestId"}``; the
    newer ones ``{"__type": "<namespace>#<Code>", "message"}``, the message under either
    spelling.
    """
    error = body.get("Error")
    if isinstance(error, dict):
        code, message, request_id = error.get("Code"), error.get("Message"), body.get("RequestId")
        return (
            code if isinstance(code, str) else None,
            message if isinstance(message, str) else None,
            request_id if isinstance(request_id, str) else None,
        )
    kind = body.get("__type")
    if not isinstance(kind, str):
        return None
    message = body.get("message") or body.get("Message")
    return kind.rpartition("#")[2], message if isinstance(message, str) else None, None


def _aws_header_fields(kind: str, body: object) -> tuple[str, str | None]:
    """(code, message) of an AWS error that is named in a header, which can carry a
    namespace after a colon, with ``{"message": "..."}`` as its body."""
    said = (body.get("message") or body.get("Message")) if isinstance(body, dict) else None
    return kind.partition(":")[0], said if isinstance(said, str) else None


_KUSTO_PLACE = re.compile(r"\[line:position=(\d+):(\d+)\]")
_KUSTO_PLACE_SAID = re.compile(
    r"(?P<text>.*) \(line (?P<line>\d+), position (?P<position>\d+)\)", re.S
)


def kusto_place(message: str) -> tuple[str, int, int] | None:
    """A Kusto error's message split from the place in the query it names, as
    ``_kusto_fields`` writes it: (the message, the line, the position on that line), each
    counted from 1; None when it names no place."""
    said = _KUSTO_PLACE_SAID.fullmatch(message)
    if said is None:
        return None
    return said["text"], int(said["line"]), int(said["position"])


def _kusto_fields(error: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
    """(code, message, None) from a Kusto error: the innermost ``innererror``'s, since the
    outer ones only say the request failed ("Request is invalid and cannot be executed"),
    with the line and position of a syntax error, which only its ``@message`` gives."""
    inner = error
    while isinstance(inner.get("innererror"), dict):
        inner = inner["innererror"]
    code = inner.get("code") if isinstance(inner.get("code"), str) else None
    message = inner.get("message") if isinstance(inner.get("message"), str) else None
    if message is None and isinstance(error.get("message"), str):
        # Key Vault nests a code alone, and says the rest (the address refused) outside it.
        message = error["message"]
    full = inner.get("@message")
    place = _KUSTO_PLACE.search(full) if isinstance(full, str) else None
    if message and place:
        message = f"{message} (line {place[1]}, position {place[2]})"
    return code, message, None


def _atlassian_message(body: Mapping[str, Any]) -> str | None:
    messages = body.get("errorMessages")
    said = [message for message in messages if isinstance(message, str)] if messages else []
    errors = body.get("errors")
    if isinstance(errors, dict):
        # Jira says what is wrong with a field under the field's name.
        said += [f"{name}: {why}" for name, why in errors.items() if isinstance(why, str)]
    if said:
        return "; ".join(said)
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        first = errors[0]
        parts = [first.get("title"), first.get("detail")]
        return ": ".join(str(part) for part in parts if isinstance(part, str) and part) or None
    return None


def _readable(message: str) -> str:
    """One readable line from a service error message.

    Some services put a JSON document inside the message (Graph's PIM errors, Intune,
    which nests two deep); those are unwrapped to their inner code and message. Line
    breaks are flattened, and the result is capped so one error cannot flood a terminal.
    """
    codes: list[str] = []
    text = message.strip()
    for _ in range(3):
        if not text.startswith("{"):
            break
        try:
            inner = json.loads(text)
        except ValueError:
            break
        if not isinstance(inner, dict):
            break
        code = inner.get("errorCode") or inner.get("ErrorCode") or inner.get("code")
        if isinstance(code, str) and code:
            codes.append(code)
        found = inner.get("message") or inner.get("Message")
        if not isinstance(found, str):
            text = ""
            break
        text = found.strip()
    flat = " ".join(text.split())
    readable = ": ".join([*codes, flat] if flat else codes)
    return readable if len(readable) <= 400 else readable[:397] + "..."


def _hint(status: int, text: str) -> str | None:
    if status == 403 and "suspended" in text:
        return "the service is suspended in this tenant, usually because its licence or trial ended"
    if status == 403 and (
        "client address is not authorized" in text or "forbiddenbyfirewall" in text
    ):
        return "the resource's firewall does not allow this machine's IP address"
    if status in {401, 403} and ("forbidden" in text or "permission" in text):
        return "the token was accepted but lacks the permission this call needs"
    return {
        401: "the API rejected the token; check its audience, tenant and expiry",
        403: "the signed-in identity lacks a role or permission for this call",
    }.get(status)


_DEFAULT_PORTS = {"https": 443, "http": 80}


def _origin(parts: SplitResult) -> tuple[str, str, int | None]:
    """A URL's scheme, host (lower case) and port, the scheme's own port when it names
    none, so ``https://host:443`` and ``https://host`` are the same place."""
    try:
        port = parts.port
    except ValueError:
        port = -1  # a port that cannot be read matches no client's
    return parts.scheme, (parts.hostname or "").lower(), port or _DEFAULT_PORTS.get(parts.scheme)


def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_link_local


def _path(url: str) -> str:
    return urlsplit(url).path


class ServiceClient:
    """A client for one service's API, built on an ``ApiClient`` (``self.api``).

    Every service client (Entra, Defender, a Key Vault, ServiceNow's tables, ...) is one:
    close it, or use it in a ``with`` block, to release the HTTP session it made.
    """

    def __init__(self, api: ApiClient) -> None:
        self.api = api

    def close(self) -> None:
        """Close the HTTP session, when this client made it."""
        self.api.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
