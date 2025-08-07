# Escáner de red ARP (Scapy)

Escáner de red basado en ARP con Scapy. Descubre hosts activos en una subred enviando peticiones ARP por broadcast y recopilando las respuestas.

## Características
- Detección de hosts (IP y MAC) en un CIDR (p. ej. `192.168.1.0/24`).
- Timeout configurable.

## Requisitos
- Python 3.8+
- `scapy` (`pip install scapy`)
- Permisos adecuados para enviar paquetes (root en la mayoría de sistemas)

## Uso
```bash
python3 arp_scanner.py -t 192.168.1.0/24 [--timeout 2]
```

## Salida esperada
```
IP              MAC
192.168.1.1     00:11:22:33:44:55
192.168.1.10    aa:bb:cc:dd:ee:ff
```

## Consideraciones
- ARP opera en capa 2; no descubre hosts más allá del mismo dominio de broadcast.
- Úselo únicamente en redes para las que tenga autorización.
