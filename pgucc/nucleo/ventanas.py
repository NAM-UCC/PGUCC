"""
Une los contadores de puerto con las etiquetas, por ventana de 2 s y por puerto
de borde. Es puro: recibe listas ya leídas y devuelve filas (dicts); escribir
el CSV es cosa de un adaptador.

Viene de proyecto-grado/captura/dataset.py; la lógica de deltas, interpolación
y etiquetado no cambia. Cambios:
- Las 7 features se calculan aquí con features.calcular (implementación única).
- `role` de la ventana = el de mayor prioridad que tuvo el host en ella
  (antes era el del inicio de la ventana, que no cuadraba con label_ataque=1
  cuando el ataque empezaba a mitad de ventana).

Features = DELTAS de los contadores en la ventana (nunca acumulados). Cada
contador se INTERPOLA en los bordes de la ventana entre las dos muestras que
lo rodean; si el hueco entre muestras supera MAX_HUECO_S, la fila sale con
muestreo_ok=0 para que la fusión la descarte.
"""

from typing import Dict, List, Optional, Tuple

from pgucc.nucleo import features

VENTANA_S = 2.0
MAX_HUECO_S = 3.0
CONTADORES = ("rx_pkts", "rx_bytes", "tx_pkts", "tx_bytes")
PRIORIDAD_ROL = {"attacker": 3, "victim": 2, "legit": 1, "idle": 0}

CAMPOS = (["session_id", "host", "dpid", "port", "iface", "win_inicio", "win_fin",
           "d_rx_pkts", "d_rx_bytes", "d_tx_pkts", "d_tx_bytes"]
          + list(features.FEATURES)
          + ["label_ataque", "label_victim", "role", "attack_type", "traffic_type",
             "transition", "muestreo_ok"])


def construir_filas(session_id: str, inicio: float, fin: float,
                    bordes: Dict[Tuple[int, int], Tuple[str, str]],
                    stats: List[dict], etiquetas: List[dict],
                    ventana_s: float = VENTANA_S) -> List[dict]:
    """`bordes` = {(dpid, port): (host, iface)}. `stats` = muestras con ts, dpid,
    port y los 4 contadores acumulados. `etiquetas` = líneas de etiquetas.jsonl."""
    lineas = _por_host(etiquetas)
    series = {}
    for s in stats:
        clave = (int(s["dpid"]), int(s["port"]))
        if clave in bordes:
            series.setdefault(clave, []).append((float(s["ts"]), s))
    for serie in series.values():
        serie.sort(key=lambda x: x[0])

    filas = []
    n = int((fin - inicio) // ventana_s)
    for i in range(n):
        a = inicio + i * ventana_s
        b = a + ventana_s
        for clave in sorted(series):
            d = _deltas(series[clave], a, b)
            if d is None:
                continue
            host, iface = bordes[clave]
            et = etiqueta_ventana(lineas.get(host, []), a, b)
            fila = {"session_id": session_id, "host": host, "dpid": clave[0],
                    "port": clave[1], "iface": iface,
                    "win_inicio": round(a, 3), "win_fin": round(b, 3)}
            for k in CONTADORES:
                fila["d_" + k] = d[k]
            fila.update({k: round(v, 4) for k, v in features.calcular(
                d["rx_pkts"], d["rx_bytes"], d["tx_pkts"], d["tx_bytes"], ventana_s).items()})
            fila.update(et)
            fila["muestreo_ok"] = d["muestreo_ok"]
            filas.append(fila)
    return filas


def _por_host(etiquetas):
    tl = {}
    for e in etiquetas:
        tl.setdefault(e["host"], []).append(e)
    for h in tl:
        tl[h].sort(key=lambda e: e["ts"])
    return tl


def estado_en(linea_tiempo: List[dict], t: float) -> Optional[dict]:
    """Último estado con ts <= t."""
    estado = None
    for e in linea_tiempo:
        if e["ts"] <= t:
            estado = e
        else:
            break
    return estado


def etiqueta_ventana(linea_tiempo: List[dict], a: float, b: float) -> dict:
    """label=1 si estuvo activa en cualquier momento de [a, b); transition=1 si
    hubo un cambio estrictamente dentro."""
    inicial = estado_en(linea_tiempo, a)
    estados = ([inicial] if inicial else []) + [e for e in linea_tiempo if a < e["ts"] < b]
    transition = 1 if any(a < e["ts"] < b for e in linea_tiempo) else 0
    if not estados:
        return {"label_ataque": 0, "label_victim": 0, "role": "idle", "attack_type": "",
                "traffic_type": "", "transition": transition}
    at = next((e["attack_type"] for e in reversed(estados) if e["label_ataque"]), None)
    tt = next((e["traffic_type"] for e in reversed(estados) if e["traffic_type"]), None)
    return {
        "label_ataque": 1 if any(e["label_ataque"] for e in estados) else 0,
        "label_victim": 1 if any(e["label_victim"] for e in estados) else 0,
        "role": max((e["role"] for e in estados), key=lambda r: PRIORIDAD_ROL.get(r, 0)),
        "attack_type": at or "",
        "traffic_type": tt or "",
        "transition": transition,
    }


def _deltas(serie, a, b):
    ia, ib = _tramo(serie, a), _tramo(serie, b)
    if ia is None or ib is None:
        return None
    out = {k: max(0, int(round(_valor(serie, ib, b, k) - _valor(serie, ia, a, k))))
           for k in CONTADORES}
    hueco = max(serie[j + 1][0] - serie[j][0] for j in range(ia, ib + 1)
                if serie[j][0] < b and serie[j + 1][0] > a)
    out["muestreo_ok"] = 1 if hueco <= MAX_HUECO_S else 0
    return out


def _tramo(serie, t):
    for j in range(len(serie) - 1):
        if serie[j][0] <= t < serie[j + 1][0]:
            return j
    if len(serie) >= 2 and t == serie[-1][0]:
        return len(serie) - 2
    return None


def _valor(serie, j, t, k):
    (t0, s0), (t1, s1) = serie[j], serie[j + 1]
    if t1 == t0:
        return float(s1[k])
    return float(s0[k]) + (float(s1[k]) - float(s0[k])) * (t - t0) / (t1 - t0)
