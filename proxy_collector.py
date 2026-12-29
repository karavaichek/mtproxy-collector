# Adapted from Telegram Proxy Collector by kort0881 (MIT).
# https://github.com/kort0881/telegram-proxy-collector/tree/7c767ebe77482c6a5d8f4b7330c2da13f61eb7ad
# See LICENSE.proxy-collector.txt for the copyright and permission notice.
"""Collect MTProxy candidates and refresh a last-known-good catalog."""

import asyncio
import base64
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from html import unescape
from urllib import error, parse, request


LOG = logging.getLogger(__name__)
CATALOG_INTERVAL = 2 * 3600
CATALOG_RETRY_INTERVAL = 60
MAX_CATALOG_BYTES = 8 * 1024 * 1024
SOURCE_TIMEOUT = 6
SOURCE_CONCURRENCY = 10
MAX_COLLECTED_PROXIES = 300
VERIFIED_PATH = "verified/proxy_ru_verified.txt"
REPO = "kort0881/telegram-proxy-collector"
VERIFIED_URLS = (
    f"https://raw.githubusercontent.com/{REPO}/refs/heads/main/{VERIFIED_PATH}",
    f"https://api.github.com/repos/{REPO}/contents/{VERIFIED_PATH}?ref=main",
)
# The upstream project's own generated lists are reserved for fallback.
SOURCE_URLS = (
    "https://moonlunavpn.com/proxies.txt",
    "https://moonlunavpn.com/proxies.json",
    "https://tgmtproxy.github.io/mtproxy/proxies.txt",
    "https://tgmtproxy.github.io/mtproxy/proxies.json",
    "https://board-02.quki-hub.com:8443/proxy/list.txt",
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
    "https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/refs/heads/master/all_proxies.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGProto/refs/heads/main/proxies.txt",
    "https://raw.githubusercontent.com/kubiknubika/my-tg-proxies/refs/heads/main/data/proxies.json",
    "https://raw.githubusercontent.com/shablin/mtproto-proxy/refs/heads/main/data/valid_proxy.json",
    "https://raw.githubusercontent.com/helptmoop/Free-Telegram-Proxies/refs/heads/main/global-iran-russia-proxies.txt",
    "https://raw.githubusercontent.com/helptmoop/Free-Telegram-Proxies/refs/heads/main/turkmenistan-global-iran-russia.txt",
    "https://raw.githubusercontent.com/Argh94/Proxy-List/refs/heads/main/MTProto.txt",
    "https://raw.githubusercontent.com/McDaived/ProxyDaiv/refs/heads/main/public/proxies.json",
    "https://raw.githubusercontent.com/weltimistar777-crypto/MTProxy/refs/heads/main/proxy.txt",
    "https://raw.githubusercontent.com/Therealwh/MTPproxyLIST/refs/heads/main/verified/proxy_all_verified.txt",
    "https://raw.githubusercontent.com/Therealwh/MTPproxyLIST/refs/heads/main/verified/proxy_all_tme_verified.txt",
    "https://raw.githubusercontent.com/Airuop/MTProtoCollector/refs/heads/main/proxy/mtproto.json",
    "https://raw.githubusercontent.com/blog1703/tgonline/refs/heads/main/proxies.txt",
    "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/refs/heads/main/protocols/mtproto.txt",
)
LINK_PATTERN = re.compile(r"(?:tg://proxy|https://(?:t\.me|telegram\.me)/proxy)\?[^\s<>\x22\x27]+", re.I)
HOST_PATTERN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", re.I | re.ASCII)


TRIPLE_PATTERN = re.compile(
    r"(?<![\w:/.-])(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.-]*):([0-9]{1,5}):([a-f0-9]{32,540})(?![a-z0-9])",
    re.I | re.ASCII,
)
DOWNLOAD_ERRORS = (OSError, ValueError, http.client.HTTPException)


@dataclass(frozen=True)
class MTProxy:
    host: str
    port: int
    mode: str
    secret: str = field(repr=False)


def public_address(address):
    return address.is_global and not address.is_multicast and not address.is_reserved


def normalize_proxy(host: str, port: str, secret: str, *, public_only: bool):
    host = host.lower().rstrip(".")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
            return None
    else:
        if public_only and not public_address(ip):
            return None
        host = ip.compressed

    if not secret or len(secret) > 546:
        return None
    try:
        if re.fullmatch(r"(?:[a-fA-F0-9]{2})+", secret):
            key = bytes.fromhex(secret)
        else:
            key = base64.b64decode(secret + "=" * (-len(secret) % 4), altchars=b"-_", validate=True)
    except ValueError:
        return None
    if len(key) == 16:
        mode = "plain"
    elif len(key) == 17 and key[0] == 0xDD:
        mode = "dd"
    elif 18 <= len(key) <= 270 and key[0] == 0xEE:
        mode = "ee"
    else:
        return None
    return MTProxy(host, int(port), mode, key.hex())


def parse_proxies(text: str, *, public_only=True):
    text = unescape(text)
    fields = []
    for link in LINK_PATTERN.findall(text):
        query = parse.parse_qs(parse.urlsplit(link).query.replace("+", "%2B"))
        fields.append(tuple(query.get(key, [""])[0] for key in ("server", "port", "secret")))
    fields.extend(TRIPLE_PATTERN.findall(text))

    if text.lstrip().startswith(("[", "{")):
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            data = None
        if isinstance(data, dict):
            data = next((data[key] for key in ("proxies", "data", "results")
                         if isinstance(data.get(key), list)), [data])
        if isinstance(data, list):
            fields.extend((str(item.get("host") or item.get("server") or item.get("ip") or ""),
                           str(item.get("port", "")), str(item.get("secret", "")))
                          for item in data if isinstance(item, dict) and item.get("secret"))

    proxies = {}
    for host, port, secret in fields:
        proxy = normalize_proxy(host, port, secret, public_only=public_only)
        if proxy is not None:
            proxies[proxy] = None
    return list(proxies)


def serialize_proxies(proxies):
    return "\n".join("tg://proxy?" + parse.urlencode({
        "server": proxy.host, "port": proxy.port, "secret": proxy.secret,
    }) for proxy in proxies)


def read_text(stream):
    payload = stream.read(MAX_CATALOG_BYTES + 1)
    if len(payload) > MAX_CATALOG_BYTES:
        raise ValueError("список слишком большой")
    return payload.decode("utf-8-sig")


def fetch_text(url, *, github_api=False):
    headers = {"User-Agent": "QuitSmokingBot/MTProxy"}
    if github_api:
        headers["Accept"] = "application/vnd.github.raw+json"
    req = request.Request(url, headers=headers)
    with request.urlopen(req, timeout=SOURCE_TIMEOUT) as stream:
        text = read_text(stream)
    if github_api and text.lstrip().startswith("{"):
        payload = json.loads(text)
        encoded = payload.get("content")
        if payload.get("encoding") == "base64" and isinstance(encoded, str):
            return base64.b64decode(encoded).decode("utf-8-sig")
    return text


def download_reason(exc):
    if isinstance(exc, error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, error.URLError):
        exc = exc.reason
    if isinstance(exc, socket.gaierror):
        return "сбой DNS"
    if isinstance(exc, ssl.SSLError):
        return "сбой TLS"
    if isinstance(exc, TimeoutError):
        return "таймаут"
    if isinstance(exc, OSError) and exc.errno is not None:
        return f"{type(exc).__name__} (errno {exc.errno})"
    return type(exc).__name__ if isinstance(exc, BaseException) else "URLError"


async def collect_proxies():
    loop = asyncio.get_running_loop()

    def read_source(url):
        try:
            proxies = parse_proxies(fetch_text(url))
        except DOWNLOAD_ERRORS as exc:
            return [], download_reason(exc)
        return proxies, None if proxies else "пустой список"

    # Keep HTTP downloads out of the default executor used by DNS during reconnects.
    pool = ThreadPoolExecutor(max_workers=SOURCE_CONCURRENCY, thread_name_prefix="proxy-collector")
    try:
        results = await asyncio.gather(*(loop.run_in_executor(pool, read_source, url) for url in SOURCE_URLS))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    failures = Counter(reason for _, reason in results if reason is not None)
    if failures:
        LOG.info("Источники коллектора: %d из %d дали прокси. Сбои: %s.",
                 len(results) - sum(failures.values()), len(results),
                 ", ".join(f"{reason}: {count}" for reason, count in sorted(failures.items())))

    # Take candidates from each source in turn so that a large feed cannot crowd out the rest.
    candidates = {}
    queues = deque(iter(pool) for pool, _ in results if pool)
    while queues and len(candidates) < MAX_COLLECTED_PROXIES:
        pool = queues.popleft()
        proxy = next(pool, None)
        if proxy is not None:
            candidates[proxy] = None
            queues.append(pool)
    return list(candidates)


async def github_fallback():
    for url in VERIFIED_URLS:
        host = parse.urlsplit(url).hostname
        try:
            text = await asyncio.to_thread(fetch_text, url, github_api=host == "api.github.com")
            proxies = parse_proxies(text)
            if proxies:
                return proxies[:MAX_COLLECTED_PROXIES]
            LOG.warning("Резервный список MTProxy (%s) пуст или некорректен.", host)
        except DOWNLOAD_ERRORS as exc:
            LOG.warning("Не удалось скачать резервный список MTProxy (%s): %s.", host, download_reason(exc))
    return []


def read_local_catalog(path):
    with path.open("rb") as stream:
        return parse_proxies(read_text(stream), public_only=False)


class ProxyCatalog:
    def __init__(self, *, cached_text="", local_path=None, save=None):
        self.local_path = local_path
        self.save = save
        self.last_good = parse_proxies(cached_text) if local_path is None else []
        self.proxies = self.last_good
        self.public_only = local_path is None

    async def refresh(self, check_routes):
        if self.local_path is not None:
            try:
                proxies = await asyncio.to_thread(read_local_catalog, self.local_path)
            except DOWNLOAD_ERRORS as exc:
                LOG.warning("Не удалось прочитать локальный список MTProxy (%s). Сохранённых прокси: %d.",
                            download_reason(exc), len(self.proxies))
                return None
            return await self.validate(proxies, "локальный файл", check_routes)

        collected = await collect_proxies()
        confirmed = await self.validate(collected, "коллектор", check_routes)
        if confirmed:
            return confirmed
        LOG.warning("Коллектор не нашёл доступных MTProxy. Проверяю резервный файл GitHub.")
        fallback = await github_fallback()
        confirmed = await self.validate(fallback, "резервный файл GitHub", check_routes)
        if confirmed:
            return confirmed
        # Keep the last confirmed cache. Newly found candidates stay in memory for reconnects.
        self.proxies = list(dict.fromkeys([*self.last_good, *collected, *fallback]))[:MAX_COLLECTED_PROXIES]
        LOG.warning("Новый список MTProxy недоступен. Сохранённых прокси: %d. Кандидатов для повторов: %d.",
                    len(self.last_good), len(self.proxies))
        return None

    async def validate(self, proxies, source, check_routes):
        if not proxies:
            return None
        LOG.info("MTProxy (%s): получено %d кандидатов.", source, len(proxies))
        routes = await check_routes(proxies, public_only=self.public_only)
        if not routes:
            if self.local_path is not None:
                self.proxies = list(dict.fromkeys([*proxies, *self.last_good]))
            return None

        confirmed = [route.proxy for route in routes]
        if self.save is not None and confirmed != self.last_good:
            self.save(serialize_proxies(confirmed))
        self.last_good = confirmed
        self.proxies = list(dict.fromkeys([*confirmed, *proxies]))
        LOG.info("Список MTProxy обновлён (%s): %d маршрутов с ответом Telegram.", source, len(confirmed))
        return routes
