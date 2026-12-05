import argparse
import math
import sys
import threading

from traceroute.models import ProbeResult, Protocol, TracerouteConfig
from traceroute.prober import create_prober
from traceroute.tracer import Tracer, resolve_target
from traceroute.whois import WhoisClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traceroute",
        add_help=False,
        description="Утилита traceroute с поддержкой ICMP, TCP и UDP для IPv4 и IPv6.",
    )
    parser.add_argument(
        "-h",
        "--help",
        action="help",
        help="Показать эту справку и выйти",
    )
    parser.add_argument(
        "-t",
        dest="timeout",
        type=float,
        default=2.0,
        help="Таймаут ожидания ответа в секундах (по умолчанию 2)",
    )
    parser.add_argument(
        "-p",
        dest="port",
        type=int,
        default=None,
        help="Порт назначения (для tcp или udp)",
    )
    parser.add_argument(
        "-n",
        dest="max_hops",
        type=int,
        default=30,
        help="Максимальное количество запросов (по умолчанию 30)",
    )
    parser.add_argument(
        "-v",
        dest="resolve_as",
        action="store_true",
        help="Вывод номера автономной системы (AS) через whois",
    )
    parser.add_argument(
        "ip_address",
        help="IP-адрес (IPv4/IPv6) назначения",
    )
    parser.add_argument(
        "protocol",
        type=str.lower,
        choices=[p.value for p in Protocol],
        help="Протокол отправки пакетов (tcp, udp, icmp)",
    )
    return parser


def parse_args(argv: list[str] | None = None) -> TracerouteConfig:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("Таймаут (-t) должен быть конечным числом больше 0")
    if not (1 <= args.max_hops <= 255):
        parser.error("Количество запросов (-n) должно быть в диапазоне от 1 до 255")
    if args.port is not None and not (1 <= args.port <= 65535):
        parser.error("Порт (-p) должен быть в диапазоне от 1 до 65535")

    return TracerouteConfig(
        target=args.ip_address,
        protocol=Protocol(args.protocol),
        port=args.port,
        timeout=args.timeout,
        max_hops=args.max_hops,
        resolve_as=args.resolve_as,
    )


def format_hop_line(hop: int, result: ProbeResult, show_as: bool) -> str:
    if result.ip is None:
        return f"{hop} *"

    time_str = f"{result.time_ms:.2f}" if result.time_ms is not None else "*"
    if show_as:
        as_str = result.as_number if result.as_number is not None else "*"
        return f"{hop} {result.ip} {time_str} {as_str}"
    return f"{hop} {result.ip} {time_str}"


def run(argv: list[str] | None = None) -> int:
    config = parse_args(argv)

    if config.protocol == Protocol.ICMP and config.port is not None:
        print(
            "Предупреждение: параметр -p (порт) игнорируется для протокола icmp.",
            file=sys.stderr,
        )

    try:
        target_ip, is_v6 = resolve_target(config.target)
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    prober = create_prober(
        protocol=config.protocol,
        target_ip=target_ip,
        is_v6=is_v6,
        port=config.port,
        timeout=config.timeout,
    )
    whois_client = WhoisClient() if config.resolve_as else None
    tracer = Tracer(
        prober=prober,
        max_hops=config.max_hops,
        whois_client=whois_client,
    )

    error: Exception | None = None

    def worker() -> None:
        nonlocal error
        try:
            for hop, result in tracer.run():
                print(format_hop_line(hop, result, show_as=config.resolve_as), flush=True)
        except Exception as exc:
            error = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    try:
        while thread.is_alive():
            thread.join(timeout=0.1)
    except KeyboardInterrupt:
        return 130

    if isinstance(error, PermissionError):
        print(
            "Ошибка: требуются права root",
            file=sys.stderr,
        )
        return 1
    if error is not None:
        raise error

    return 0
