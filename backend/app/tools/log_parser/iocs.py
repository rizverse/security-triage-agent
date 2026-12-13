"""Local indicator extraction and display defanging."""

import re
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, ip_address
from urllib.parse import urlsplit, urlunsplit

from pydantic import JsonValue

from app.tools.log_parser.models import ExtractedIOC, HashAlgorithm, IndicatorType, NormalizedEvent

_SCHEME = re.compile(r"\bhxxp(s?)://", re.IGNORECASE)
_URL = re.compile(r"""\bhttps?://[^\s<>"'\\]+""", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w]|\.[0-9])")
_IP_CANDIDATE = re.compile(r"(?<![\w:])[0-9a-f:.]++(?![\w:])", re.IGNORECASE | re.ASCII)
_DOMAIN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?![\w-]|\.[\w-])",
    re.IGNORECASE | re.ASCII,
)
_HASH = re.compile(r"\b[a-f0-9]{32,64}\b", re.IGNORECASE)
_PORT_FIELD = re.compile(
    r"\b(?:[sd]pt|(?:(?:source|destination|src|dst|client|server)[_ -]?)?port)"
    r"(?:\s*+[:=]\s*+|\s++)([0-9]{1,5})(?![0-9])",
    re.IGNORECASE,
)
_ENDPOINT = re.compile(r"\[([0-9a-f:.]+)\]:([0-9]{1,5})(?![0-9])", re.IGNORECASE)
_KEY_VALUE = re.compile(
    r"""\b([a-z][a-z0-9_-]{0,63})\s*+=\s*+(?:"([^"]+)"|'([^']+)'|(\S+))""",
    re.IGNORECASE,
)
_HASHES: dict[int, HashAlgorithm] = {32: "md5", 40: "sha1", 64: "sha256"}
_USER_KEYS = {
    "user",
    "username",
    "suser",
    "duser",
    "accountname",
    "subjectusername",
    "targetusername",
}
_PROCESS_KEYS = {
    "process",
    "processname",
    "newprocessname",
    "image",
    "parentimage",
    "program",
    "sproc",
    "dproc",
    "processpath",
    "applicationname",
}
_PORT_KEYS = {
    "port",
    "srcport",
    "dstport",
    "sourceport",
    "destinationport",
    "clientport",
    "serverport",
    "spt",
    "dpt",
}


def refang(text: str) -> str:
    """Restore common defanged schemes, dots, and colons for local analysis."""
    text = text.replace("[.]", ".").replace("[:]", ":")
    return _SCHEME.sub(lambda match: "https://" if match[1] else "http://", text)


def _address(value: str) -> IPv4Address | IPv6Address | None:
    try:
        address = ip_address(value)
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class _Indicators:
    def __init__(self) -> None:
        self.values: dict[tuple[IndicatorType, str], ExtractedIOC] = {}
        self.internal: dict[tuple[IndicatorType, str], ExtractedIOC] = {}

    def add(
        self,
        kind: IndicatorType,
        value: str,
        *,
        defanged: str | None = None,
        is_internal: bool = False,
        algorithm: HashAlgorithm | None = None,
    ) -> None:
        destination = self.internal if is_internal else self.values
        key = (kind, value)
        if key not in destination:
            destination[key] = ExtractedIOC(
                type=kind,
                refanged=value,
                defanged=defanged or value,
                hash_algorithm=algorithm,
            )

    def host(self, value: str) -> None:
        value = value.rstrip(".").lower()
        if address := _address(value):
            canonical = str(address)
            self.add(
                "ip",
                canonical,
                defanged=canonical.replace(".", "[.]").replace(":", "[:]"),
                is_internal=not address.is_global or address.is_multicast or address.is_reserved,
            )
        elif len(value) <= 253 and _DOMAIN.fullmatch(value):
            self.add("domain", value, defanged=value.replace(".", "[.]"))

    def port(self, value: str) -> None:
        if re.fullmatch(r"[0-9]{1,5}", value):
            port = int(value)
            if 0 <= port <= 65535:
                self.add("port", str(port))

    def url(self, value: str) -> None:
        try:
            parsed = urlsplit(value.rstrip(".,;!)}"))
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            return
        if not host:
            return

        self.host(host)
        if port is not None:
            self.port(str(port))
        # User-info is unnecessary for the indicator and could contain credentials.
        authority = parsed.netloc.rsplit("@", 1)[-1].lower()
        suffix = (parsed.path, parsed.query, parsed.fragment)
        canonical = urlunsplit((parsed.scheme, authority, *suffix))
        display_scheme = "hxxps" if parsed.scheme == "https" else "hxxp"
        display = urlunsplit((display_scheme, authority.replace(".", "[.]"), *suffix))
        self.add("url", canonical, defanged=display)

    def field(self, key: str, value: str) -> bool:
        key = re.sub(r"[^a-z0-9]", "", key.lower())
        value = value.strip()
        if key in _USER_KEYS:
            if value not in {"", "-"}:
                self.add("user", value)
        elif key in _PROCESS_KEYS:
            if value not in {"", "-"}:
                self.add("process", value)
        elif key in _PORT_KEYS:
            self.port(value)
        else:
            return False
        return True

    def text(self, raw: str) -> None:
        text = refang(raw)
        for match in _KEY_VALUE.finditer(text):
            value = next(value for value in match.groups()[1:] if value is not None)
            self.field(match[1], value)

        def collect_url(match: re.Match[str]) -> str:
            self.url(match[0])
            return " "

        # Scan remaining text separately so URL paths do not become standalone IOCs.
        text = _URL.sub(collect_url, text)
        for match in _IP_CANDIDATE.finditer(text):
            candidate = match[0].strip(".")
            if ":" in candidate and (address := _address(candidate)) is not None:
                self.host(str(address))
        for match in _IPV4.finditer(text):
            if match.end() < len(text) and text[match.end()] == ":":
                port = re.match(r":([0-9]{1,5})(?![0-9])", text[match.end() : match.end() + 7])
                if port:
                    self.port(port[1])
            self.host(match[0])
        for match in _ENDPOINT.finditer(text):
            if _address(match[1]) is not None:
                self.host(match[1])
                self.port(match[2])
        for match in _DOMAIN.finditer(text):
            self.host(match[0])
        for match in _HASH.finditer(text):
            if algorithm := _HASHES.get(len(match[0])):
                self.add("hash", match[0].lower(), algorithm=algorithm)
        for match in _PORT_FIELD.finditer(text):
            self.port(match[1])


def extract_iocs(
    events: Iterable[NormalizedEvent],
) -> tuple[list[ExtractedIOC], list[ExtractedIOC]]:
    """Collect and sort indicators, keeping non-public IPs in a separate list."""
    indicators = _Indicators()
    for event in events:
        indicators.text(event.message)
        if event.host:
            indicators.host(refang(event.host))
        fields: list[tuple[str, JsonValue]] = list(event.fields.items())
        while fields:
            key, value = fields.pop()
            if isinstance(value, dict):
                fields.extend(value.items())
            elif isinstance(value, list):
                fields.extend((key, item) for item in value)
            elif isinstance(value, str):
                if not indicators.field(key, value):
                    indicators.text(value)
            elif type(value) is int:
                indicators.field(key, str(value))

    return (
        [indicators.values[key] for key in sorted(indicators.values)],
        [indicators.internal[key] for key in sorted(indicators.internal)],
    )
