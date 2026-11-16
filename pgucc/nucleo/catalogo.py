"""
Catálogo de tráfico: traduce cada tipo de ataque o de tráfico legítimo al
comando que se ejecuta en un host de Mininet. Es puro: devuelve cadenas y no
ejecuta nada (el ejecutor además envuelve todo en `timeout`).

Viene de proyecto-grado/generador/catalogo.py. Los comandos de ATAQUE son
idénticos. Lo nuevo (2026-11-16) es que el tráfico legítimo es parametrizable
(tasa e intervalo sorteados por el plan) y el flash crowd es HTTP real desde
varios clientes, no un ping rápido.

Para agregar un tipo basta con una entrada en ATAQUES o LEGITIMOS (principio
abierto/cerrado): las funciones de abajo no cambian.
"""

PUERTO_HTTP = 80
PRIMER_PUERTO_IPERF = 5201

# --- Ataques (hping3 con tasa controlada) -------------------------------------


def _hping_tcp(args, puerto, intervalo, ip):
    return "hping3 {} -p {} {} {}".format(args, puerto, intervalo, ip).replace("  ", " ").strip()


def _hping_udp(_args, puerto, intervalo, ip):
    return "hping3 --udp -p {} {} {}".format(puerto, intervalo, ip)


def _hping_icmp(_args, _puerto, intervalo, ip):
    return "hping3 --icmp {} {}".format(intervalo, ip)


FORMAS_ATAQUE = {"tcp": _hping_tcp, "udp": _hping_udp, "icmp": _hping_icmp}

# attack_type -> metadatos. 'vista' = D1..D4 (contrato de datos). 'proto' elige la
# forma del comando y la regla de validación contra pcap. 'baja' usa el rango de
# tasa baja. 'spoofed' = origen falso (--rand-source).
ATAQUES = {
    "syn_flood":         {"vista": "D1", "familia": "tcp_flood",   "proto": "tcp",  "args": "-S"},
    "ack_flood":         {"vista": "D1", "familia": "tcp_flood",   "proto": "tcp",  "args": "-A"},
    "synack_flood":      {"vista": "D1", "familia": "tcp_flood",   "proto": "tcp",  "args": "-S -A"},
    "udp_flood":         {"vista": "D2", "familia": "volumetrico", "proto": "udp",  "args": ""},
    "icmp_flood":        {"vista": "D2", "familia": "volumetrico", "proto": "icmp", "args": ""},
    "syn_flood_spoofed": {"vista": "D3", "familia": "spoofing",    "proto": "tcp",  "args": "-S --rand-source", "spoofed": True},
    "syn_low_rate":      {"vista": "D4", "familia": "baja_tasa",   "proto": "tcp",  "args": "-S", "baja": True},
}

VISTAS = {"D1": "tcp_flood", "D2": "volumetrico", "D3": "spoofing", "D4": "baja_tasa"}


def es_spoofed(attack_type):
    return ATAQUES[attack_type].get("spoofed", False)


def es_baja_tasa(attack_type):
    return ATAQUES[attack_type].get("baja", False)


def vista(attack_type):
    return ATAQUES[attack_type]["vista"]


def familia(attack_type):
    return ATAQUES[attack_type]["familia"]


def _micros(rate_pps):
    """Microsegundos entre paquetes para una tasa en pps (hping3 -i uN)."""
    if rate_pps <= 0:
        raise ValueError("rate_pps debe ser positivo")
    return max(1, int(round(1000000 / rate_pps)))


def comando_ataque(attack_type, target_ip, rate_pps, puerto=PUERTO_HTTP):
    if attack_type not in ATAQUES:
        raise KeyError("attack_type desconocido: {}".format(attack_type))
    info = ATAQUES[attack_type]
    intervalo = "-i u{}".format(_micros(rate_pps))
    return FORMAS_ATAQUE[info["proto"]](info["args"], puerto, intervalo, target_ip)


# --- Tráfico legítimo -----------------------------------------------------------
# Cada cliente recibe `params` sorteados por el plan:
#   http / flash_crowd: intervalo_s entre peticiones
#   iperf_tcp / iperf_udp: mbps
#   ping: intervalo_s


def _cliente_http(ip, puerto, params, _dur_s):
    # Bucle de curl; lo corta el `timeout` que pone el ejecutor.
    return ("bash -c \"while true; do curl -s -o /dev/null --max-time 2 "
            "http://{}:{}/; sleep {}; done\"".format(ip, puerto, params["intervalo_s"]))


def _cliente_iperf_tcp(ip, puerto, params, dur_s):
    # Siempre con tope (-b): sin él iperf3 llegaba a ~25 Gbit/s y tcpdump llenaba
    # el disco (proyecto-grado, sesión 42-001).
    return "iperf3 -c {} -p {} -b {}M -t {}".format(ip, puerto, params["mbps"], dur_s)


def _cliente_iperf_udp(ip, puerto, params, dur_s):
    return "iperf3 -c {} -u -b {}M -p {} -t {}".format(ip, params["mbps"], puerto, dur_s)


def _cliente_ping(ip, _puerto, params, _dur_s):
    return "ping -i {} {}".format(params["intervalo_s"], ip)


# servidor: qué debe levantar el host destino (None si nada).
# kind: 'normal' (fondo, intermitente) o 'flash_crowd' (ráfaga de varios clientes).
LEGITIMOS = {
    "http":        {"servidor": "http",  "kind": "normal",      "cliente": _cliente_http},
    "iperf_tcp":   {"servidor": "iperf", "kind": "normal",      "cliente": _cliente_iperf_tcp},
    "iperf_udp":   {"servidor": "iperf", "kind": "normal",      "cliente": _cliente_iperf_udp},
    "ping":        {"servidor": None,    "kind": "normal",      "cliente": _cliente_ping},
    "flash_crowd": {"servidor": "http",  "kind": "flash_crowd", "cliente": _cliente_http},
}


def comando_cliente(traffic_type, target_ip, puerto, params, dur_s):
    if traffic_type not in LEGITIMOS:
        raise KeyError("traffic_type desconocido: {}".format(traffic_type))
    return LEGITIMOS[traffic_type]["cliente"](target_ip, puerto, params, dur_s)


SERVIDORES = {
    "http":  lambda puerto: "python3 -m http.server {}".format(puerto),
    "iperf": lambda puerto: "iperf3 -s -p {}".format(puerto),
}


def comando_servidor(servidor, puerto):
    return SERVIDORES[servidor](puerto)


# Argumentos de `pkill -9` para limpiar restos al cerrar la sesión
# (http.server corre como python3, por eso va con -f).
PROCESOS = ("hping3", "iperf3", "ping", "curl", "-f http.server")
