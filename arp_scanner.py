#!/usr/bin/env python3
"""
Escáner de red ARP con Scapy
- Descubre hosts activos en un CIDR enviando peticiones ARP
- Interfaz opcional
- Timeout y reintentos configurables
"""
import argparse
from typing import List, Tuple

from scapy.all import ARP, Ether, srp, conf  # type: ignore


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Escáner de red ARP (Scapy)")
    p.add_argument("-t", "--target", required=True, help="CIDR objetivo, p. ej. 192.168.1.0/24")
    p.add_argument("-i", "--iface", help="Interfaz de red (opcional)")
    p.add_argument("--timeout", type=int, default=2, help="Timeout de respuesta en segundos (por defecto: 2)")
    p.add_argument("--retry", type=int, default=1, help="Número de reintentos (por defecto: 1)")
    return p.parse_args()


def scan_network(target: str, iface: str | None, timeout: int, retry: int) -> List[Tuple[str, str]]:
    if iface:
        conf.iface = iface

    paquete = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
    respondidos, _ = srp(paquete, timeout=timeout, retry=retry, verbose=False)

    resultados: List[Tuple[str, str]] = []
    for _, rcv in respondidos:
        ip = rcv.psrc
        mac = rcv.hwsrc
        resultados.append((ip, mac))
    return resultados


def main() -> None:
    args = parse_args()
    hosts = scan_network(args.target, args.iface, args.timeout, args.retry)

    print(f"{'IP':<15} {'MAC':<17}")
    for ip, mac in hosts:
        print(f"{ip:<15} {mac:<17}")


if __name__ == "__main__":
    main()
