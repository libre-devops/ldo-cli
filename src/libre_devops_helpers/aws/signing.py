"""Signature Version 4: how every request to an AWS API is signed.

AWS takes no token. The caller hashes the request (its method, path, query, some of its
headers and its body), signs the hash with a key derived from the secret access key, the
day, the region and the service, and sends the signature in the Authorization header. AWS
does the same sum and compares. The secret itself never travels.

``Signer`` is what a client gives ``core.http.ApiClient`` as its ``signer``. ``sign`` is the
sum itself, with the time passed in. Not for S3, which signs its path differently.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qsl, quote, urlsplit

from libre_devops_helpers.aws.credentials import Credentials, CredentialSource
from libre_devops_helpers.core.auth import utc_now

ALGORITHM = "AWS4-HMAC-SHA256"
_TERMINATOR = "aws4_request"
# What a URI may hold unescaped (RFC 3986's unreserved characters): the rest is escaped.
_UNRESERVED = "-_.~"
_SPACES = re.compile(r"\s+")
_DEFAULT_PORTS = {"https": 443, "http": 80}
# Besides the host and every x-amz- header, the headers whose values are signed. The rest
# (User-Agent, Accept) can be changed by a proxy on the way without breaking the signature.
_ALSO_SIGNED = frozenset({"content-type"})


class Signer:
    """Signs requests to one service in one region, with credentials asked for each time.

    Call it as ``core.http.ApiClient`` calls its signer: with the method, the URL, the
    headers the request goes with and its body, for the headers that sign it.
    """

    def __init__(
        self,
        credentials: CredentialSource,
        service: str,
        region: str,
        *,
        now: Callable[[], datetime] = utc_now,
    ) -> None:
        self._credentials = credentials
        self.service = service
        self.region = region
        self._now = now

    def __call__(
        self, method: str, url: str, headers: Mapping[str, str], body: bytes
    ) -> dict[str, str]:
        """The headers that sign this request, as it is now."""
        return sign(
            self._credentials.get(),
            self.service,
            self.region,
            method,
            url,
            headers,
            body,
            now=self._now(),
        )


def sign(
    credentials: Credentials,
    service: str,
    region: str,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    *,
    now: datetime,
) -> dict[str, str]:
    """The headers that sign one request at ``now``: ``X-Amz-Date``, ``X-Amz-Security-Token``
    for temporary credentials, and ``Authorization``.

    ``url`` is the request's own, already percent-encoded as it will be sent. Of ``headers``,
    Content-Type and any ``x-amz-`` ones are signed along with the host and the two this adds.
    """
    stamp = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    parts = urlsplit(url)
    added = {"X-Amz-Date": stamp}
    if credentials.session_token:
        added["X-Amz-Security-Token"] = credentials.session_token
    signed = _signed_headers({**headers, **added}, _host(parts.scheme, parts.hostname, parts.port))
    names = ";".join(sorted(signed))
    canonical = "\n".join(
        [
            method.upper(),
            _canonical_path(parts.path),
            _canonical_query(parts.query),
            "".join(f"{name}:{signed[name]}\n" for name in sorted(signed)),
            names,
            hashlib.sha256(body).hexdigest(),
        ]
    )
    scope = f"{stamp[:8]}/{region}/{service}/{_TERMINATOR}"
    to_sign = "\n".join(
        [ALGORITHM, stamp, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()]
    )
    key = _signing_key(credentials.secret_access_key, stamp[:8], region, service)
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    added["Authorization"] = (
        f"{ALGORITHM} Credential={credentials.access_key_id}/{scope}, "
        f"SignedHeaders={names}, Signature={signature}"
    )
    return added


def _signed_headers(headers: Mapping[str, str], host: str) -> dict[str, str]:
    """The headers that are signed, by lower-case name, each value trimmed and with a run of
    spaces inside it made one, as AWS reads them."""
    signed = {"host": host}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered.startswith("x-amz-") or lowered in _ALSO_SIGNED:
            signed[lowered] = _SPACES.sub(" ", value.strip())
    return signed


def _host(scheme: str, hostname: str | None, port: int | None) -> str:
    """The Host header a client sends for this URL: the port only when it is not the scheme's."""
    host = (hostname or "").lower()
    if port is None or port == _DEFAULT_PORTS.get(scheme):
        return host
    return f"{host}:{port}"


def _canonical_path(path: str) -> str:
    """The path as it is signed: each segment escaped once more than it is sent, which is
    what every service but S3 expects."""
    return quote(path or "/", safe="/" + _UNRESERVED)


def _canonical_query(query: str) -> str:
    """The query as it is signed: each name and value escaped the one strict way, in order
    of name and then of value."""
    pairs = [
        (quote(name, safe=_UNRESERVED), quote(value, safe=_UNRESERVED))
        for name, value in parse_qsl(query, keep_blank_values=True)
    ]
    return "&".join(f"{name}={value}" for name, value in sorted(pairs))


def _signing_key(secret: str, day: str, region: str, service: str) -> bytes:
    """The key a day's requests to one service in one region are signed with."""
    key = ("AWS4" + secret).encode("utf-8")
    for part in (day, region, service, _TERMINATOR):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return key
