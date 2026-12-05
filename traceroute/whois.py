import ipaddress
import re
import socket

IANA_WHOIS_SERVER = "whois.iana.org"
WHOIS_PORT = 43
DEFAULT_WHOIS_TIMEOUT = 5.0
MAX_REFERRALS = 3

_QUERY_TEMPLATES = {
    "whois.arin.net": "n + {ip}\r\n",
    "whois.apnic.net": "-V Md5.5.7 {ip}\r\n",
}

_REFERRAL_RE = re.compile(
    r"^(?:refer|ReferralServer):\s*(?:r?whois://)?([A-Za-z0-9.\-]+)",
    re.IGNORECASE | re.MULTILINE,
)
_AS_RE = re.compile(
    r"^(?:OriginAS|origin|aut-num):.*\b(?:AS)?(\d+)\b",
    re.IGNORECASE | re.MULTILINE,
)


class WhoisClient:
    def __init__(self, timeout: float = DEFAULT_WHOIS_TIMEOUT) -> None:
        self._timeout = timeout
        self._cache: dict[str, str | None] = {}

    def lookup_as(self, ip: str) -> str | None:
        if ip in self._cache:
            return self._cache[ip]

        if not self._is_public_ip(ip):
            self._cache[ip] = None
            return None

        as_number = self._resolve_as(ip)
        self._cache[ip] = as_number
        return as_number

    def _resolve_as(self, ip: str) -> str | None:
        server: str | None = IANA_WHOIS_SERVER
        visited: set[str] = set()

        while server and server not in visited and len(visited) <= MAX_REFERRALS:
            visited.add(server)
            response = self._query_server(server, self._format_query(server, ip))
            if not response:
                return None

            if as_number := self._parse_as_number(response):
                return as_number

            server = self._parse_referral(response)

        return None

    def _query_server(self, server: str, query: str) -> str:
        try:
            with socket.create_connection((server, WHOIS_PORT), timeout=self._timeout) as sock:
                sock.sendall(query.encode("ascii", errors="ignore"))
                chunks: list[bytes] = []
                while data := sock.recv(4096):
                    chunks.append(data)
            return b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            return ""

    @staticmethod
    def _format_query(server: str, ip: str) -> str:
        template = _QUERY_TEMPLATES.get(server.lower(), "{ip}\r\n")
        return template.format(ip=ip)

    @staticmethod
    def _parse_referral(response: str) -> str | None:
        match = _REFERRAL_RE.search(response)
        return match.group(1) if match else None

    @staticmethod
    def _parse_as_number(response: str) -> str | None:
        match = _AS_RE.search(response)
        return f"AS{match.group(1)}" if match else None

    @staticmethod
    def _is_public_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_global
        except ValueError:
            return False
