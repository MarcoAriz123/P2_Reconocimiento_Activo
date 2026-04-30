#!/usr/bin/env python3
"""
host_discovery.py — Descubrimiento de hosts con Scapy
=======================================================
Práctica 2: Reconocimiento Activo
Asignatura: Técnicas de Hacking | Universidad Europea

Protocolos implementados:
  - UDP          : Envía datagrama UDP; host activo responde ICMP Port Unreachable
  - TCP_ACK      : Envía segmento TCP-ACK; host accesible responde RST
  - ICMP_TS      : Envía ICMP Timestamp Request (tipo 13); host activo responde tipo 14
"""

from __future__ import annotations

import ipaddress
from typing import Union

from scapy.all import IP, TCP, UDP, ICMP, sr, conf

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

VALID_PROTOCOLS: set[str] = {"UDP", "TCP_ACK", "ICMP_TS"}
DEFAULT_PORT: int = 80
DEFAULT_TIMEOUT: int = 2


# ---------------------------------------------------------------------------
# Función principal: construcción de paquetes
# ---------------------------------------------------------------------------

def craft_discovery_pkts(
    protocols: Union[list[str], str],
    ip_range: str,
    pkt_count: dict[str, int] | None = None,
    port: int = DEFAULT_PORT,
) -> list:
    """
    Construye paquetes de descubrimiento de hosts para uno o varios protocolos.

    Parameters
    ----------
    protocols : str | list[str]
        Protocolo(s) a usar. Valores válidos: "UDP", "TCP_ACK", "ICMP_TS".
        Acepta un string único o una lista de hasta 3 strings.
    ip_range : str
        Dirección IP individual (ej: "172.20.0.2") o rango CIDR
        (ej: "172.20.0.0/24") al que se enviarán los paquetes.
    pkt_count : dict[str, int] | None, optional
        Número de paquetes a construir por protocolo.
        Ej: {"UDP": 2, "TCP_ACK": 1, "ICMP_TS": 3}
        Si no se proporciona, se construye 1 paquete de cada tipo.
    port : int, optional
        Puerto de destino para TCP y UDP. Por defecto 80.

    Returns
    -------
    list
        Lista de paquetes Scapy listos para enviar con sr().

    Raises
    ------
    TypeError
        Si protocols no es str ni list.
    ValueError
        Si se especifican más de 3 protocolos o alguno no es válido.

    Examples
    --------
    >>> pkts = craft_discovery_pkts("ICMP_TS", "172.20.0.2")
    >>> pkts = craft_discovery_pkts(["UDP", "TCP_ACK"], "172.20.0.0/28",
    ...                             pkt_count={"UDP": 2, "TCP_ACK": 1}, port=443)
    """
    # ---- Normalización de protocols ----------------------------------------
    if isinstance(protocols, str):
        protocols = [protocols]
    elif not isinstance(protocols, list):
        raise TypeError(
            f"'protocols' debe ser str o list, recibido: {type(protocols).__name__}"
        )

    if len(protocols) > 3:
        raise ValueError(
            f"Se admiten como máximo 3 protocolos, recibidos: {len(protocols)}"
        )

    # ---- Validación de protocolos ------------------------------------------
    invalid = set(protocols) - VALID_PROTOCOLS
    if invalid:
        raise ValueError(
            f"Protocolo(s) no válido(s): {invalid}\n"
            f"Opciones válidas: {VALID_PROTOCOLS}"
        )

    # ---- Valores por defecto de pkt_count ----------------------------------
    if pkt_count is None:
        pkt_count = {p: 1 for p in protocols}
    else:
        # Asegurar que todos los protocolos tienen al menos 1 paquete
        for p in protocols:
            pkt_count.setdefault(p, 1)

    # ---- Resolución del rango de IPs ---------------------------------------
    try:
        network = ipaddress.ip_network(ip_range, strict=False)
        ip_list = [str(ip) for ip in network.hosts()]
    except ValueError:
        # ip_range es una IP individual
        ip_list = [ip_range]

    if not ip_list:
        raise ValueError(f"El rango '{ip_range}' no contiene hosts válidos.")

    # ---- Construcción de paquetes ------------------------------------------
    packets: list = []

    for ip in ip_list:
        ip_layer = IP(dst=ip)

        for protocol in protocols:
            n = pkt_count.get(protocol, 1)

            for _ in range(n):
                if protocol == "UDP":
                    # UDP a puerto cerrado → ICMP Port Unreachable (host activo)
                    pkt = ip_layer / UDP(dport=port)

                elif protocol == "TCP_ACK":
                    # TCP-ACK sin conexión previa → RST (host accesible)
                    pkt = ip_layer / TCP(dport=port, flags="A")

                elif protocol == "ICMP_TS":
                    # ICMP Timestamp Request tipo 13 → Reply tipo 14 (host activo)
                    pkt = ip_layer / ICMP(type=13, code=0)

                packets.append(pkt)

    return packets


# ---------------------------------------------------------------------------
# Función auxiliar: envío y análisis de respuestas
# ---------------------------------------------------------------------------

def scan_active_hosts(
    protocols: Union[list[str], str],
    ip_range: str,
    pkt_count: dict[str, int] | None = None,
    port: int = DEFAULT_PORT,
    timeout: int = DEFAULT_TIMEOUT,
    verbose: bool = False,
) -> list[str]:
    """
    Envía paquetes de descubrimiento y devuelve la lista de IPs activas.

    Parameters
    ----------
    protocols : str | list[str]
        Protocolo(s) a usar ("UDP", "TCP_ACK", "ICMP_TS").
    ip_range : str
        IP individual o rango CIDR destino.
    pkt_count : dict[str, int] | None, optional
        Número de paquetes por protocolo (por defecto 1 de cada).
    port : int, optional
        Puerto TCP/UDP (por defecto 80).
    timeout : int, optional
        Segundos de espera por respuesta (por defecto 2).
    verbose : bool, optional
        Mostrar output detallado de Scapy (por defecto False).

    Returns
    -------
    list[str]
        Lista ordenada de IPs activas detectadas.
    """
    conf.verb = int(verbose)

    pkts = craft_discovery_pkts(protocols, ip_range, pkt_count, port)

    if not pkts:
        print("[!] No se generaron paquetes.")
        return []

    print(f"[*] Enviando {len(pkts)} paquete(s) | Protocolo(s): {protocols}")
    print(f"[*] Destino: {ip_range} | Puerto: {port} | Timeout: {timeout}s")

    answered, unanswered = sr(pkts, timeout=timeout, verbose=verbose)

    # Extraer IPs únicas que respondieron
    active_ips: set[str] = set()
    for sent, received in answered:
        active_ips.add(sent[IP].dst)

    print(f"[+] Paquetes con respuesta : {len(answered)}")
    print(f"[-] Paquetes sin respuesta : {len(unanswered)}")
    print(f"[+] IPs activas detectadas : {sorted(active_ips)}")

    return sorted(active_ips)


# ---------------------------------------------------------------------------
# Demo principal (se ejecuta con: sudo python3 host_discovery.py)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # ==============================================================
    # CONFIGURACIÓN DEL ENTORNO — ajusta si tus IPs son distintas
    # ==============================================================
    HOST_ACTIVO   = "172.20.0.2"    # Contenedor Docker con nginx + SSH
    HOST_INACTIVO = "172.20.0.100"  # IP sin host en la red
    RED_COMPLETA  = "172.20.0.0/28" # Rango pequeño para el demo de rango

    SEP = "=" * 65

    # ----------------------------------------------------------
    # DEMO 1: Los 3 protocolos → host ACTIVO
    # Esperamos respuestas de los 3 protocolos
    # ----------------------------------------------------------
    print(f"\n{SEP}")
    print("  DEMO 1: UDP + TCP_ACK + ICMP_TS → host ACTIVO (172.20.0.2)")
    print(SEP)

    resultado1 = scan_active_hosts(
        protocols=["UDP", "TCP_ACK", "ICMP_TS"],
        ip_range=HOST_ACTIVO,
        pkt_count={"UDP": 1, "TCP_ACK": 2, "ICMP_TS": 1},
        port=80,
        timeout=2,
    )

    # ----------------------------------------------------------
    # DEMO 2: UDP → host INACTIVO
    # No esperamos ninguna respuesta
    # ----------------------------------------------------------
    print(f"\n{SEP}")
    print("  DEMO 2: UDP → host INACTIVO (172.20.0.100)")
    print(SEP)

    resultado2 = scan_active_hosts(
        protocols="UDP",
        ip_range=HOST_INACTIVO,
        timeout=2,
    )

    # ----------------------------------------------------------
    # DEMO 3: ICMP_TS → rango completo de la red
    # Solo debería responder el host activo
    # ----------------------------------------------------------
    print(f"\n{SEP}")
    print(f"  DEMO 3: ICMP_TS → rango {RED_COMPLETA}")
    print(SEP)

    resultado3 = scan_active_hosts(
        protocols="ICMP_TS",
        ip_range=RED_COMPLETA,
        timeout=2,
    )

    # ----------------------------------------------------------
    # RESUMEN FINAL
    # ----------------------------------------------------------
    print(f"\n{SEP}")
    print("  RESUMEN FINAL")
    print(SEP)
    print(f"  [1] Host activo   ({HOST_ACTIVO})      → {resultado1}")
    print(f"  [2] Host inactivo ({HOST_INACTIVO}) → {resultado2}")
    print(f"  [3] Rango {RED_COMPLETA}           → {resultado3}")
    print(f"{SEP}\n")
