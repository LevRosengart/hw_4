from dataclasses import dataclass
from enum import StrEnum


class Protocol(StrEnum):
    ICMP = "icmp"
    TCP = "tcp"
    UDP = "udp"


@dataclass(frozen=True)
class ProbeResult:
    ip: str | None
    time_ms: float | None
    is_reached: bool
    as_number: str | None = None


@dataclass(frozen=True)
class TracerouteConfig:
    target: str
    protocol: Protocol
    port: int | None
    timeout: float
    max_hops: int
    resolve_as: bool
