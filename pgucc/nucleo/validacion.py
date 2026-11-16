"""
Validación de una sesión contra el pcap (incremento 1.5). Puro: recibe lo ya
leído y devuelve un dict para validacion.json.

Regla de oro (contrato): el pcap NUNCA corrige etiquetas; solo puede RECHAZAR
la sesión entera. Lo que se mira, en el pcap del puerto de borde de cada
atacante y solo en lo que ese host ENVÍA (MAC de origen = la suya):

1. Cada intervalo etiquetado como ataque tiene tráfico de su tipo hacia su
   víctima: `pps_real` ≥ MIN_FRAC_TASA × rate_pps y presente en al menos
   MIN_COBERTURA de sus segundos (si hping3 se traba a mitad, se nota).
2. El syn_flood_spoofed lleva de verdad IP de origen falsa.
3. Fuera de sus intervalos (con un margen) el atacante no manda tráfico de
   ataque: los atacantes no generan tráfico legítimo, así que cualquier cosa
   ahí es un proceso huérfano o una etiqueta que terminó antes de tiempo.
4. La sesión está `completa` y la captura salió `ok`.

`pps_real` es metadato (validación, informe), nunca feature.

`decodificar` lee las cabeceras a mano (Ethernet/IPv4/TCP/UDP/ICMP) porque el
pcap va con snaplen 96 y además así se prueba sin dpkt.
"""

import struct
from typing import Dict, Iterable, List, NamedTuple, Optional

# Umbrales (ver docs/CONTRATO_DATOS.md; calibrados con sesiones reales).
MIN_FRAC_TASA = 0.3
MIN_COBERTURA = 0.9
MIN_FRAC_SPOOFED = 0.9
MARGEN_ANTES_S = 0.5
MARGEN_DESPUES_S = 1.0
MAX_RESIDUO_PKTS = 10
MIN_DUR_S = 1.0             # intervalos más cortos (proceso_murio al instante) no se miden

PUERTO_ATAQUE = 80

SYN, ACK, SYNACK, UDP, ICMP_ECHO, OTRO = "syn", "ack", "synack", "udp", "icmp_echo", "otro"
CLASES_ATAQUE = (SYN, ACK, SYNACK, UDP, ICMP_ECHO)

# attack_type -> (clase del paquete, puerto destino o None)
FIRMAS = {
    "syn_flood": (SYN, PUERTO_ATAQUE),
    "syn_low_rate": (SYN, PUERTO_ATAQUE),
    "syn_flood_spoofed": (SYN, PUERTO_ATAQUE),
    "ack_flood": (ACK, PUERTO_ATAQUE),
    "synack_flood": (SYNACK, PUERTO_ATAQUE),
    "udp_flood": (UDP, PUERTO_ATAQUE),
    "icmp_flood": (ICMP_ECHO, None),
}
SPOOFED = ("syn_flood_spoofed",)


class Paquete(NamedTuple):
    ts: float
    src_mac: str
    src: str
    dst: str
    clase: str
    dport: Optional[int]


# --- decodificación de cabeceras ---------------------------------------------

def _mac(b):
    return ":".join("{:02x}".format(x) for x in b)


def _ip(b):
    return "{}.{}.{}.{}".format(*b)


def clase_tcp(flags: int) -> str:
    f = flags & 0x3F                      # FIN SYN RST PSH ACK URG
    if f == 0x02:
        return SYN
    if f == 0x12:
        return SYNACK
    if f == 0x10:
        return ACK
    return OTRO


def decodificar(ts: float, buf: bytes) -> Optional[Paquete]:
    """None si no es IPv4 o está demasiado truncado."""
    if len(buf) < 34:
        return None
    etype = struct.unpack("!H", buf[12:14])[0]
    off = 14
    if etype == 0x8100:                   # VLAN (no se usa, por si acaso)
        etype = struct.unpack("!H", buf[16:18])[0]
        off = 18
    if etype != 0x0800 or len(buf) < off + 20:
        return None
    ihl = (buf[off] & 0x0F) * 4
    proto = buf[off + 9]
    src, dst = _ip(buf[off + 12:off + 16]), _ip(buf[off + 16:off + 20])
    l4 = off + ihl
    clase, dport = OTRO, None
    if proto == 6 and len(buf) >= l4 + 14:
        dport = struct.unpack("!H", buf[l4 + 2:l4 + 4])[0]
        clase = clase_tcp(buf[l4 + 13])
    elif proto == 17 and len(buf) >= l4 + 4:
        dport = struct.unpack("!H", buf[l4 + 2:l4 + 4])[0]
        clase = UDP
    elif proto == 1 and len(buf) >= l4 + 1:
        clase = ICMP_ECHO if buf[l4] == 8 else OTRO
    return Paquete(ts, _mac(buf[6:12]), src, dst, clase, dport)


def coincide(p: Paquete, attack_type: str, ip_victima: str) -> bool:
    clase, puerto = FIRMAS[attack_type]
    return p.clase == clase and p.dst == ip_victima and (puerto is None or p.dport == puerto)


# --- intervalos etiquetados -----------------------------------------------------

def intervalos_ataque(etiquetas: Iterable[dict]) -> List[dict]:
    """Intervalos [inicio, fin) con label_ataque=1 por host, tal como los dejó
    el generador. `motivo_fin` dice cómo terminó (fin_programado, proceso_murio…)."""
    por_host = {}
    for e in etiquetas:
        por_host.setdefault(e["host"], []).append(e)
    out = []
    for host, lineas in sorted(por_host.items()):
        lineas.sort(key=lambda e: e["ts"])
        abierto = None
        for e in lineas:
            if abierto and (not e["label_ataque"] or e.get("evento_id") != abierto["evento_id"]):
                abierto.update(fin=e["ts"], motivo_fin=e.get("motivo"))
                out.append(abierto)
                abierto = None
            if e["label_ataque"] and abierto is None:
                abierto = {"host": host, "evento_id": e.get("evento_id"),
                           "attack_type": e["attack_type"], "rate_pps": e.get("rate_pps"),
                           "inicio": e["ts"]}
        if abierto:
            abierto.update(fin=lineas[-1]["ts"], motivo_fin="sin_cierre")
            out.append(abierto)
    return sorted(out, key=lambda x: (x["inicio"], x["host"]))


# --- validación -----------------------------------------------------------------

def medir_intervalo(iv: dict, enviados: List[Paquete], ip_host: str, ip_victima: str) -> dict:
    a, b = iv["inicio"], iv["fin"]
    dur = b - a
    tipo = iv["attack_type"]
    ps = [p for p in enviados if a <= p.ts < b and coincide(p, tipo, ip_victima)]
    n = len(ps)
    segundos = max(1, int(dur))
    con_trafico = len({int(p.ts - a) for p in ps if p.ts - a < segundos})
    rate = iv.get("rate_pps") or 0.0
    r = dict(iv, victima_ip=ip_victima, dur_s=round(dur, 3), n_pkts=n,
             pps_real=round(n / dur, 2) if dur > 0 else 0.0,
             cobertura=round(con_trafico / segundos, 3),
             frac_spoofed=round(sum(1 for p in ps if p.src != ip_host) / n, 3) if n else None)
    r["ratio_real_nominal"] = round(r["pps_real"] / rate, 3) if rate else None
    problemas = []
    if dur < MIN_DUR_S:
        r["medido"] = False
    else:
        r["medido"] = True
        if n == 0:
            problemas.append("sin_trafico")
        else:
            if rate and r["pps_real"] < MIN_FRAC_TASA * rate:
                problemas.append("tasa_baja")
            if r["cobertura"] < MIN_COBERTURA:
                problemas.append("trafico_intermitente")
            if tipo in SPOOFED and r["frac_spoofed"] < MIN_FRAC_SPOOFED:
                problemas.append("no_spoofed")
    r["problemas"] = problemas
    r["ok"] = not problemas
    return r


def residuo(intervalos_host: List[dict], enviados: List[Paquete], desde: float,
            hasta: float) -> int:
    """Paquetes de ataque enviados fuera de los intervalos del host (con margen)."""
    tramos = [(iv["inicio"] - MARGEN_ANTES_S, iv["fin"] + MARGEN_DESPUES_S)
              for iv in intervalos_host]
    return sum(1 for p in enviados
               if p.clase in CLASES_ATAQUE and desde <= p.ts <= hasta
               and not any(a <= p.ts <= b for a, b in tramos))


def validar(sesion: dict, plan: dict, captura: Optional[dict], etiquetas: List[dict],
            enviados_por_host: Dict[str, List[Paquete]]) -> dict:
    """`enviados_por_host`: paquetes con MAC de origen del host, leídos del pcap
    de su borde, para cada host con rol attacker."""
    motivos = []
    if sesion.get("estado") != "completa":
        motivos.append("estado_sesion:{}".format(sesion.get("estado")))
    if not captura:
        motivos.append("sin_captura")
    elif captura.get("estado") != "ok":
        motivos.append("captura:{}".format(captura.get("estado")))

    hosts = sesion["hosts"]
    destinos = {e["evento_id"]: e["targets"] for e in plan["eventos"]}
    ivs = intervalos_ataque(etiquetas)
    eventos = []
    for iv in ivs:
        victima = destinos.get(iv["evento_id"], [None])[0]
        ip_v = hosts.get(victima, {}).get("ip", "?")
        r = medir_intervalo(iv, enviados_por_host.get(iv["host"], []),
                            hosts[iv["host"]]["ip"], ip_v)
        r["victima"] = victima
        eventos.append(r)
        if not r["ok"]:
            motivos.append("{}:{}:{}".format(iv["evento_id"], iv["host"],
                                              ",".join(r["problemas"])))

    restos = {}
    desde, hasta = sesion["inicio_ts"], sesion["fin_ts"]
    for host, enviados in sorted(enviados_por_host.items()):
        n = residuo([iv for iv in ivs if iv["host"] == host], enviados, desde, hasta)
        restos[host] = n
        if n > MAX_RESIDUO_PKTS:
            motivos.append("trafico_sin_etiqueta:{}:{}".format(host, n))

    pps_evento = {}
    for r in eventos:
        pps_evento[r["evento_id"]] = round(pps_evento.get(r["evento_id"], 0.0) + r["pps_real"], 2)
    return {
        "session_id": sesion["session_id"],
        "estado": "ok" if not motivos else "rechazada",
        "motivos": motivos,
        "eventos": eventos,
        "pps_real_por_evento": pps_evento,
        "residuo_por_host": restos,
        "umbrales": {"min_frac_tasa": MIN_FRAC_TASA, "min_cobertura": MIN_COBERTURA,
                     "min_frac_spoofed": MIN_FRAC_SPOOFED, "max_residuo_pkts": MAX_RESIDUO_PKTS,
                     "margen_s": [MARGEN_ANTES_S, MARGEN_DESPUES_S]},
    }
