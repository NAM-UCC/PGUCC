"""
Implementación ÚNICA de las features que ve el modelo (OBJETIVO.md, principio 6).
La usan la fusión (para escribir los CSV de cada vista), el notebook de
entrenamiento y, más adelante, el defensor en vivo.

Todas salen de los deltas de una ventana (principio 3) y van por segundo, para
que no dependan del largo de la ventana: el defensor puede leer contadores a
otro ritmo y obtener las mismas magnitudes.

Nunca entran como features: session_id, host, dpid, port, tiempos, role,
attack_type ni nada de etiquetas (eso es metadato o verdad).
"""

FEATURES = [
    "rx_pps",             # paquetes/s que ENVÍA el host (rx del puerto del switch)
    "tx_pps",             # paquetes/s que RECIBE el host
    "rx_Bps",             # bytes/s que envía
    "tx_Bps",             # bytes/s que recibe
    "rx_bytes_por_pkt",   # tamaño medio de lo que envía (SYN ~54 B, iperf ~1500 B)
    "tx_bytes_por_pkt",   # tamaño medio de lo que recibe
    "ratio_tx_rx_pkts",   # recibe/envía: un flood envía mucho y recibe poco
]


def calcular(d_rx_pkts, d_rx_bytes, d_tx_pkts, d_tx_bytes, ventana_s):
    """Features de una ventana a partir de sus deltas. Devuelve {nombre: float}
    con las claves de FEATURES, en ese orden."""
    d_rx_pkts, d_rx_bytes = float(d_rx_pkts), float(d_rx_bytes)
    d_tx_pkts, d_tx_bytes = float(d_tx_pkts), float(d_tx_bytes)
    ventana_s = float(ventana_s)
    if ventana_s <= 0:
        raise ValueError("ventana_s debe ser positiva")
    return {
        "rx_pps": d_rx_pkts / ventana_s,
        "tx_pps": d_tx_pkts / ventana_s,
        "rx_Bps": d_rx_bytes / ventana_s,
        "tx_Bps": d_tx_bytes / ventana_s,
        "rx_bytes_por_pkt": d_rx_bytes / d_rx_pkts if d_rx_pkts > 0 else 0.0,
        "tx_bytes_por_pkt": d_tx_bytes / d_tx_pkts if d_tx_pkts > 0 else 0.0,
        # +1 evita dividir por cero en ventanas en las que el host no envía nada.
        "ratio_tx_rx_pkts": d_tx_pkts / (d_rx_pkts + 1.0),
    }


def desde_fila(fila):
    """Features de una fila de maestro.csv (valores como texto o número)."""
    ventana = float(fila["win_fin"]) - float(fila["win_inicio"])
    return calcular(fila["d_rx_pkts"], fila["d_rx_bytes"],
                    fila["d_tx_pkts"], fila["d_tx_bytes"], ventana)
