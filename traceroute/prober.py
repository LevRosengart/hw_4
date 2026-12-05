import logging
import os
import time
from abc import ABC, abstractmethod

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6TimeExceeded,
    IPv6,
)
from scapy.packet import Packet, Raw
from scapy.sendrecv import sr1

from traceroute.models import ProbeResult, Protocol

BASE_PORT = 40_000
DEFAULT_TCP_PORT = 80
DEFAULT_UDP_PORT = 33_434

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
conf.verb = 0


class Prober(ABC):
    def __init__(self, target_ip: str, is_v6: bool, timeout: float) -> None:
        self.target_ip = target_ip
        self.is_v6 = is_v6
        self.timeout = timeout

    def build_ip_header(self, ttl: int) -> Packet:
        if self.is_v6:
            return IPv6(hlim=ttl, dst=self.target_ip)
        return IP(ttl=ttl, dst=self.target_ip)

    @abstractmethod
    def build_transport_header(self, ttl: int) -> Packet: ...

    def probe(self, ttl: int) -> ProbeResult:
        packet = self.build_ip_header(ttl) / self.build_transport_header(ttl)
        start = time.perf_counter()
        response = sr1(packet, timeout=self.timeout, verbose=False)
        fallback_ms = (time.perf_counter() - start) * 1000.0

        if response is None:
            return ProbeResult(ip=None, time_ms=None, is_reached=False)

        time_ms = self._extract_rtt_ms(packet, response, fallback_ms)
        return ProbeResult(
            ip=response.src,
            time_ms=time_ms,
            is_reached=self._is_target_reached(response),
        )

    @staticmethod
    def _extract_rtt_ms(packet: Packet, response: Packet, fallback_ms: float) -> float:
        sent_time = getattr(packet, "sent_time", None)
        recv_time = getattr(response, "time", None)
        if sent_time is not None and recv_time is not None:
            return max(0.0, (float(recv_time) - float(sent_time)) * 1000.0)
        return max(0.0, fallback_ms)

    def _is_target_reached(self, response: Packet) -> bool:
        if response.haslayer(ICMP):
            icmp_type = response.getlayer(ICMP).type
            if icmp_type == 11:
                return False
            if icmp_type in (0, 3):
                return True

        if response.haslayer(ICMPv6TimeExceeded):
            return False
        if response.haslayer(ICMPv6EchoReply) or response.haslayer(ICMPv6DestUnreach):
            return True
        if response.haslayer(TCP) or response.haslayer(UDP):
            return True

        return response.src == self.target_ip


class IcmpProber(Prober):
    def __init__(self, target_ip: str, is_v6: bool, timeout: float) -> None:
        super().__init__(target_ip=target_ip, is_v6=is_v6, timeout=timeout)
        self._probe_id = os.getpid() & 0xFFFF

    def build_transport_header(self, ttl: int) -> Packet:
        seq = ttl & 0xFFFF
        if self.is_v6:
            return ICMPv6EchoRequest(id=self._probe_id, seq=seq)
        return ICMP(id=self._probe_id, seq=seq)


class TcpProber(Prober):
    def __init__(
        self, target_ip: str, is_v6: bool, timeout: float, target_port: int
    ) -> None:
        super().__init__(target_ip=target_ip, is_v6=is_v6, timeout=timeout)
        self.target_port = target_port

    def build_transport_header(self, ttl: int) -> Packet:
        sport = BASE_PORT + (ttl % 20_000)
        return TCP(sport=sport, dport=self.target_port, flags="S", seq=ttl)


class UdpProber(Prober):
    def __init__(
        self, target_ip: str, is_v6: bool, timeout: float, target_port: int
    ) -> None:
        super().__init__(target_ip=target_ip, is_v6=is_v6, timeout=timeout)
        self.target_port = target_port

    def build_transport_header(self, ttl: int) -> Packet:
        sport = BASE_PORT + (ttl % 20_000)
        return UDP(sport=sport, dport=self.target_port) / Raw(b"traceroute")


def create_prober(
    protocol: Protocol,
    target_ip: str,
    is_v6: bool,
    port: int | None,
    timeout: float,
) -> Prober:
    if protocol == Protocol.ICMP:
        return IcmpProber(target_ip=target_ip, is_v6=is_v6, timeout=timeout)
    if protocol == Protocol.TCP:
        resolved_port = port if port is not None else DEFAULT_TCP_PORT
        return TcpProber(
            target_ip=target_ip,
            is_v6=is_v6,
            timeout=timeout,
            target_port=resolved_port,
        )
    if protocol == Protocol.UDP:
        resolved_port = port if port is not None else DEFAULT_UDP_PORT
        return UdpProber(
            target_ip=target_ip,
            is_v6=is_v6,
            timeout=timeout,
            target_port=resolved_port,
        )
