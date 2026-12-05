import ipaddress
from collections.abc import Iterator

from traceroute.models import ProbeResult
from traceroute.prober import Prober
from traceroute.whois import WhoisClient


def resolve_target(target: str) -> tuple[str, bool]:
    try:
        addr = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(f"Некорректный IP-адрес: {target}") from exc
    return str(addr), addr.version == 6


class Tracer:
    def __init__(
        self,
        prober: Prober,
        max_hops: int,
        whois_client: WhoisClient | None = None,
    ) -> None:
        self._prober = prober
        self._max_hops = max_hops
        self._whois_client = whois_client

    def run(self) -> Iterator[tuple[int, ProbeResult]]:
        for hop in range(1, self._max_hops + 1):
            result = self._prober.probe(hop)
            if result.ip is not None and self._whois_client is not None:
                as_number = self._whois_client.lookup_as(result.ip)
                result = ProbeResult(
                    ip=result.ip,
                    time_ms=result.time_ms,
                    is_reached=result.is_reached,
                    as_number=as_number,
                )
            yield hop, result
            if result.is_reached:
                break
