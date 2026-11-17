"""
Contadores acumulados (respuestas de port stats) → ventanas con features.

Es lo que hace el defensor en vivo con cada respuesta del switch: por puerto
guarda la muestra anterior y, si llega la siguiente a ~2 s, calcula los deltas
y las 7 features con nucleo.features.calcular (la MISMA función que armó el
dataset). Si el hueco es raro (< 1 s o > 3,5 s) o el contador retrocede
(reinicio del switch), descarta esa ventana y vuelve a empezar desde la
muestra nueva.
"""

from pgucc.nucleo import features

DT_MIN, DT_MAX = 1.0, 3.5


class Ventanas:
    def __init__(self):
        self._prev = {}           # (dpid, port) -> muestra

    def alimentar(self, m):
        """`m` = {ts, dpid, port, host, rx_pkts, rx_bytes, tx_pkts, tx_bytes}.
        Devuelve (host, ts, feats) o None."""
        clave = (m["dpid"], m["port"])
        prev = self._prev.get(clave)
        self._prev[clave] = m
        if prev is None:
            return None
        dt = float(m["ts"]) - float(prev["ts"])
        d = {k: m[k] - prev[k] for k in ("rx_pkts", "rx_bytes", "tx_pkts", "tx_bytes")}
        if not DT_MIN <= dt <= DT_MAX or any(v < 0 for v in d.values()):
            return None
        return m["host"], float(m["ts"]), features.calcular(
            d["rx_pkts"], d["rx_bytes"], d["tx_pkts"], d["tx_bytes"], dt)
