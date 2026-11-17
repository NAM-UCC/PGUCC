"""
Reglas puras de la captura (incremento 1.4). Las usan el colector Ryu
(controller, Python 3.8) y el grabador (mininet, Python 3.10).

- La SEÑAL `datos/sesion_activa.json` dice al colector en qué carpeta escribir.
  Lleva `expira_ts`: si el generador muere sin borrarla (SIGKILL), el colector
  deja de escribir solo y no ensucia una sesión vieja para siempre.
- `linea_port_stats`: el formato de una línea de port_stats.jsonl.
- `revisar_muestreo`: criterio de 1.4 (una muestra cada 2 ± 0,5 s por puerto).
- `resumen_tcpdump`: lee las estadísticas que tcpdump imprime al salir.
"""

import re
from typing import Dict, Iterable, Optional, Tuple

ARCHIVO_SENAL = "sesion_activa.json"
ARCHIVO_STATS = "port_stats.jsonl"
PERIODO_S = 2.0
TOLERANCIA_S = 0.5
CONTADORES = ("rx_pkts", "rx_bytes", "tx_pkts", "tx_bytes",
              "rx_drop", "tx_drop", "rx_errs", "tx_errs")


# --- señal --------------------------------------------------------------------

def senal(session_id: str, carpeta_rel: str, inicio_ts: float, expira_ts: float,
          defensa: Optional[dict] = None) -> dict:
    """`carpeta_rel` es relativa a la raíz de datos: cada contenedor la monta
    en un lugar distinto y la resuelve contra la suya. `defensa` (Parte 3) =
    {"modo": "observar"|"bloquear", "protegidos": [hosts]}: si está, el defensor
    del controller actúa en esta sesión."""
    if carpeta_rel.startswith("/") or ".." in carpeta_rel.split("/"):
        raise ValueError("carpeta_rel debe ser relativa y sin '..': " + carpeta_rel)
    d = {"session_id": session_id, "carpeta": carpeta_rel,
         "inicio_ts": round(inicio_ts, 3), "expira_ts": round(expira_ts, 3)}
    if defensa is not None:
        if defensa.get("modo") not in ("observar", "bloquear"):
            raise ValueError("defensa.modo debe ser observar o bloquear")
        d["defensa"] = {"modo": defensa["modo"], "protegidos": sorted(defensa.get("protegidos", []))}
    return d


def senal_vigente(d: Optional[dict], ahora: float) -> bool:
    if not isinstance(d, dict):
        return False
    try:
        rel = d["carpeta"]
        return (bool(d["session_id"]) and isinstance(rel, str) and not rel.startswith("/")
                and ".." not in rel.split("/") and ahora < float(d["expira_ts"]))
    except (KeyError, TypeError, ValueError):
        return False


# --- port stats ---------------------------------------------------------------

def linea_port_stats(ts: float, dpid: int, port: int, host: str, iface: str,
                     c: Dict[str, int]) -> dict:
    """Una muestra: contadores ACUMULADOS de OpenFlow tal cual (rx = lo que el
    switch recibe del host = lo que el host envía)."""
    d = {"ts": round(ts, 3), "dpid": int(dpid), "port": int(port),
         "host": host, "iface": iface}
    for k in CONTADORES:
        d[k] = int(c.get(k, 0))
    return d


def revisar_muestreo(lineas: Iterable[dict], bordes: Dict[Tuple[int, int], str],
                     periodo_s: float = PERIODO_S, tolerancia_s: float = TOLERANCIA_S,
                     desde: float = None, hasta: float = None) -> dict:
    """Intervalos entre muestras por puerto de borde. `bordes` = {(dpid, port): iface}.
    ok = todos los puertos tienen muestras y todos los intervalos caen en
    periodo ± tolerancia. Los contadores nunca deben bajar."""
    series = {}
    for x in lineas:
        clave = (int(x["dpid"]), int(x["port"]))
        ts = float(x["ts"])
        if clave not in bordes:
            continue
        if (desde is not None and ts < desde) or (hasta is not None and ts > hasta):
            continue
        series.setdefault(clave, []).append(x)
    puertos = {}
    ok = True
    for clave, iface in sorted(bordes.items()):
        serie = sorted(series.get(clave, []), key=lambda x: x["ts"])
        dts = [b["ts"] - a["ts"] for a, b in zip(serie, serie[1:])]
        fuera = [round(d, 3) for d in dts if abs(d - periodo_s) > tolerancia_s]
        retrocesos = sum(1 for a, b in zip(serie, serie[1:])
                         for k in ("rx_pkts", "tx_pkts", "rx_bytes", "tx_bytes")
                         if b[k] < a[k])
        p = {"muestras": len(serie), "fuera_de_rango": len(fuera),
             "peores": sorted(fuera, key=lambda d: -abs(d - periodo_s))[:5],
             "dt_min": round(min(dts), 3) if dts else None,
             "dt_max": round(max(dts), 3) if dts else None,
             "dt_medio": round(sum(dts) / len(dts), 3) if dts else None,
             "retrocesos": retrocesos}
        p["ok"] = len(serie) >= 2 and not fuera and not retrocesos
        ok = ok and p["ok"]
        puertos[iface] = p
    return {"ok": ok, "periodo_s": periodo_s, "tolerancia_s": tolerancia_s,
            "puertos": puertos}


# --- tcpdump ------------------------------------------------------------------

_RE_TCPDUMP = {
    "capturados": re.compile(r"(\d+) packets? captured"),
    "recibidos_filtro": re.compile(r"(\d+) packets? received by filter"),
    "descartados_kernel": re.compile(r"(\d+) packets? dropped by kernel"),
}


def resumen_tcpdump(texto: str) -> dict:
    """Las 3 cifras finales de tcpdump; None si no aparecen (murió sin cerrar)."""
    out = {}
    for k, rx in _RE_TCPDUMP.items():
        m = rx.search(texto or "")
        out[k] = int(m.group(1)) if m else None
    out["escuchando"] = "listening on" in (texto or "")
    return out
