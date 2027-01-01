"""Signed, SSRF-hardened thumbnail proxy for image search.

Trivet ships `img-src 'self' data:` so search results never leak the user's IP or
timing to random third-party hosts. Image search routes thumbnails through `/img`
using an HMAC-signed URL minted during server-side rendering:

  1. Only URLs signed by this instance are fetched (no open proxy).
  2. Every DNS answer on every redirect hop must be a global unicast address
     (blocks loopback, RFC1918, link-local, CGNAT, and IPv4-mapped IPv6).
  3. Only raster image types are returned, capped at 4 MB, with SVG and HTML
     explicitly rejected so `/img` can never execute active content.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import os
import socket
import weakref
from collections import OrderedDict
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

import auth

MAX_URL_LEN = 2048
MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_REDIRECTS = 3
SIG_HEX_LEN = 24

CACHE_MAX_ITEMS = 96
CACHE_MAX_BYTES = 12 * 1024 * 1024

ALLOWED_MEDIA_TYPES = {
    "image/jpeg": "image/jpeg",
    "image/jpg": "image/jpeg",
    "image/pjpeg": "image/jpeg",
    "image/png": "image/png",
    "image/webp": "image/webp",
    "image/gif": "image/gif",
    "image/avif": "image/avif",
}


class ProxyError(Exception):
    """Upstream image could not be fetched or failed validation."""


class DisallowedTarget(ProxyError):
    """URL failed scheme, hostname, or public-IP validation."""


_CLIENT: httpx.AsyncClient | None = None
_SEMS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = weakref.WeakKeyDictionary()
_INFLIGHT: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[tuple[str, int], asyncio.Task[tuple[bytes, str]]]]" = weakref.WeakKeyDictionary()
_LRU: OrderedDict[str, tuple[bytes, str]] = OrderedDict()
_LRU_BYTES = 0


def _sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _SEMS.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(12)
        _SEMS[loop] = sem
    return sem


def _inflight() -> dict[tuple[str, int], asyncio.Task[tuple[bytes, str]]]:
    loop = asyncio.get_running_loop()
    inflight = _INFLIGHT.get(loop)
    if inflight is None:
        inflight = {}
        _INFLIGHT[loop] = inflight
    return inflight


class _PublicOnlyBackend:
    """Resolve DNS once, verify every returned IP is public, and connect directly to it.

    Eliminates DNS-rebinding TOCTOU between pre-flight validation and TCP connect while
    preserving TLS SNI / certificate verification against the original hostname.
    """

    def __init__(self, inner) -> None:
        self._inner = inner

    async def connect_tcp(self, host: str, port: int, timeout=None,
                          local_address=None, socket_options=None):
        clean_host = (host or "").strip()
        try:
            ipaddress.ip_address(clean_host.split("%", 1)[0])
        except ValueError:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(
                    clean_host, port, type=socket.SOCK_STREAM
                )
            except OSError as exc:
                raise ProxyError("DNS lookup failed") from exc
            if not infos:
                raise ProxyError("no DNS records")
            ips: list[str] = []
            for *_, sockaddr in infos:
                if not sockaddr or not is_public_ip(str(sockaddr[0])):
                    raise DisallowedTarget("resolved to non-public address")
                ip_str = str(sockaddr[0])
                if ip_str not in ips:
                    ips.append(ip_str)
            target_ip = ips[0]
        else:
            if not is_public_ip(clean_host):
                raise DisallowedTarget("non-public IP literal")
            target_ip = clean_host
        return await self._inner.connect_tcp(
            target_ip, port, timeout=timeout,
            local_address=local_address, socket_options=socket_options,
        )

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


def _uses_public_only_backend(http: httpx.AsyncClient) -> bool:
    """True when `http` routes all requests through `_PublicOnlyBackend`."""
    if getattr(http, "_mounts", None):
        return False
    transport = getattr(http, "_transport", None)
    pool = getattr(transport, "_pool", None)
    return isinstance(getattr(pool, "_network_backend", None), _PublicOnlyBackend)


def _client() -> httpx.AsyncClient:
    global _CLIENT
    if _CLIENT is None:
        transport = httpx.AsyncHTTPTransport(
            trust_env=False,
            limits=httpx.Limits(max_connections=24, max_keepalive_connections=12),
        )
        pool = getattr(transport, "_pool", None)
        if pool is not None and hasattr(pool, "_network_backend"):
            pool._network_backend = _PublicOnlyBackend(pool._network_backend)
        _CLIENT = httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            timeout=httpx.Timeout(8.0, connect=3.0),
            follow_redirects=False,
            headers={"User-Agent": "trivet/0.2 (+image-proxy)"},
        )
    return _CLIENT


def _valid_http_url(url: str) -> bool:
    if not url or len(url) > MAX_URL_LEN:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def sign_url(url: str) -> str:
    """Mint a compact HMAC tag binding `url` to this instance's session secret & epoch."""
    if not _valid_http_url(url):
        return ""
    secret = auth.session_secret()
    if not secret:
        return ""
    try:
        epoch = str(int(os.environ.get("TRIVET_SESSION_EPOCH", "0") or 0))
    except ValueError:
        epoch = "0"
    key = f"trivet-thumb-v1:{epoch}:".encode() + secret.encode()
    return hmac.new(key, url.encode(), hashlib.sha256).hexdigest()[:SIG_HEX_LEN]


def verify_sig(url: str, sig: str) -> bool:
    if not sig or len(sig) != SIG_HEX_LEN:
        return False
    expected = sign_url(url)
    if not expected:
        return False
    return hmac.compare_digest(expected, sig)


def proxy_path(url: str) -> str:
    sig = sign_url(url)
    if not sig:
        return ""
    return "/img?" + urlencode({"u": url, "sig": sig})


def is_public_ip(raw: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        # Strip IPv6 zone identifiers if present.
        ip = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


def _validate_target_url(url: str) -> tuple[str, int] | None:
    """Validate URL syntax, port, and literal IPs without performing DNS I/O.

    Returns `(host, port)` for hostnames that require DNS resolution, or `None`
    for validated public IP literals.
    """
    if not _valid_http_url(url):
        raise DisallowedTarget("invalid URL")
    parts = urlsplit(url)
    host = (parts.hostname or "").strip()
    try:
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise DisallowedTarget("invalid port") from exc

    # Literal IP fast-path without touching DNS.
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return host, port
    if not is_public_ip(host):
        raise DisallowedTarget("non-public IP literal")
    return None


async def _ensure_public_target(url: str) -> None:
    target = _validate_target_url(url)
    if target is None:
        return
    host, port = target

    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        raise ProxyError("DNS lookup failed") from exc
    if not infos:
        raise ProxyError("no DNS records")
    for *_, sockaddr in infos:
        if not sockaddr or not is_public_ip(str(sockaddr[0])):
            raise DisallowedTarget("resolved to non-public address")


def detect_raster_type(content_type: str, head: bytes) -> str | None:
    """Return a safe raster MIME type via strict magic-byte sniffing.

    Never trusts upstream Content-Type alone so SVG/HTML/arbitrary blobs cannot
    slip through even with a forged `image/png` header or leading UTF BOM.
    """
    if not head:
        return None
    stripped = head.lstrip(b"\xef\xbb\xbf\xff\xfe\xfe\xff \t\r\n")
    if stripped.startswith((b"<", b"<!--")):
        return None

    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(head) >= 12 and head[4:8] == b"ftyp" and head[8:12] in (
        b"avif", b"avis", b"mif1", b"msf1", b"MA1B", b"MA1A",
    ):
        return "image/avif"
    return None


def _cache_get(url: str) -> tuple[bytes, str] | None:
    hit = _LRU.get(url)
    if hit is not None:
        _LRU.move_to_end(url)
    return hit


def _cache_put(url: str, data: bytes, media_type: str) -> None:
    global _LRU_BYTES
    if len(data) > CACHE_MAX_BYTES // 4:
        return
    old = _LRU.pop(url, None)
    if old is not None:
        _LRU_BYTES -= len(old[0])
    _LRU[url] = (data, media_type)
    _LRU_BYTES += len(data)
    while len(_LRU) > CACHE_MAX_ITEMS or _LRU_BYTES > CACHE_MAX_BYTES:
        _, (evicted, _) = _LRU.popitem(last=False)
        _LRU_BYTES -= len(evicted)


async def _fetch_uncached(
    url: str, http: httpx.AsyncClient
) -> tuple[bytes, str]:
    use_backend_dns = _uses_public_only_backend(http)
    cur = url
    async with _sem():
        cached = _cache_get(url)
        if cached is not None:
            return cached

        for _ in range(MAX_REDIRECTS + 1):
            if use_backend_dns:
                _validate_target_url(cur)
            else:
                await _ensure_public_target(cur)
            try:
                async with http.stream(
                    "GET",
                    cur,
                    headers={"Accept": "image/avif,image/webp,image/png,image/jpeg,*/*;q=0.5"},
                ) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location", "").strip()
                        if not loc:
                            raise ProxyError("redirect without location")
                        cur = urljoin(cur, loc)
                        continue
                    if resp.status_code != 200:
                        raise ProxyError(f"HTTP {resp.status_code}")

                    cl = resp.headers.get("content-length")
                    if cl and cl.isdigit() and int(cl) > MAX_IMAGE_BYTES:
                        raise ProxyError("image exceeds size cap")

                    content_type = resp.headers.get("content-type", "")
                    buf = bytearray()
                    media_type: str | None = None
                    async for chunk in resp.aiter_bytes():
                        if len(buf) + len(chunk) > MAX_IMAGE_BYTES:
                            raise ProxyError("image exceeds size cap")
                        buf.extend(chunk)
                        if media_type is None and len(buf) >= 32:
                            media_type = detect_raster_type(content_type, bytes(buf[:32]))
                            if not media_type:
                                raise ProxyError("unsupported media type")
            except httpx.HTTPError as exc:
                raise ProxyError(type(exc).__name__) from exc

            if media_type is None:
                media_type = detect_raster_type(content_type, bytes(buf[:32]))
                if not media_type:
                    raise ProxyError("unsupported media type")
            body = bytes(buf)
            _cache_put(url, body, media_type)
            return body, media_type

    raise ProxyError("too many redirects")


async def fetch_thumbnail(
    url: str, client: httpx.AsyncClient | None = None
) -> tuple[bytes, str]:
    """Fetch, validate, and size-cap a remote thumbnail."""
    cached = _cache_get(url)
    if cached is not None:
        return cached

    http = client or _client()
    inflight = _inflight()
    key = (url, id(http))
    task = inflight.get(key)
    if task is None or task.done():
        task = asyncio.create_task(_fetch_uncached(url, http))
        inflight[key] = task

        def _cleanup(done: asyncio.Task[tuple[bytes, str]]) -> None:
            if inflight.get(key) is done:
                inflight.pop(key, None)
            if not done.cancelled():
                done.exception()

        task.add_done_callback(_cleanup)

    return await asyncio.shield(task)
