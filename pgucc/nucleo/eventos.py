"""
Métricas por EVENTO (2.5). Las métricas por ventana no dicen si el sistema
sirve para defender: un modelo con 80 % de recall por ventana puede detectar
todos los ataques en 2 s, y otro con buen recall global puede no detectar
ninguno de los ataques cortos.

Un evento es una racha de ventanas de ataque (label 1) del MISMO host en la
MISMA sesión, consecutivas en el tiempo. Si entre dos ventanas de ataque hay un
hueco mayor que `max_hueco_s`, empieza otro evento. (Los ataques de una sesión
están separados por >= 5 s más las ventanas de transición que la fusión quita,
así que con 4 s no se mezclan, y una sola ventana perdida no parte un evento.)

Por evento:
- detectado: alguna de sus ventanas está en alarma;
- latencia_s: t_rel de la primera alarma − t_rel de la primera ventana del
  evento. Es desde la primera ventana COMPLETA de ataque (la de transición no
  está en el dataset), así que la latencia real es hasta ~2 s mayor;
- frac_ventanas: fracción de sus ventanas en alarma.

Falsas alarmas: sobre las ventanas normales (label 0), por hora de tráfico de
un puerto, contadas como ventanas y como EPISODIOS (rachas de ventanas
normales seguidas en alarma). El defensor bloquearía una vez por episodio.

Biblioteca estándar: el defensor de la Parte 3 podrá usar las mismas reglas.
"""

from collections import defaultdict
from typing import Dict, Iterable, List, Optional

from pgucc.nucleo.estadistica import percentil

VENTANA_S = 2.0


def _series(filas: Iterable[dict]) -> Dict[tuple, List[dict]]:
    por = defaultdict(list)
    for f in filas:
        por[(f["session_id"], f["host"])].append(f)
    for k in por:
        por[k].sort(key=lambda f: float(f["t_rel"]))
    return por


def eventos(filas: Iterable[dict], max_hueco_s: float = 4.0) -> List[dict]:
    """filas: dicts con session_id, host, t_rel, label, alarma y, opcionalmente,
    attack_type y rx_pps. Devuelve un dict por evento."""
    out = []
    for (sid, host), serie in sorted(_series(filas).items()):
        actual: Optional[List[dict]] = None
        for f in serie:
            if int(f["label"]) != 1:
                continue
            if actual and float(f["t_rel"]) - float(actual[-1]["t_rel"]) <= max_hueco_s:
                actual.append(f)
            else:
                if actual:
                    out.append(_resumen(sid, host, actual))
                actual = [f]
        if actual:
            out.append(_resumen(sid, host, actual))
    return out


def _resumen(sid, host, vs):
    t0 = float(vs[0]["t_rel"])
    alarmas = [float(f["t_rel"]) for f in vs if f["alarma"]]
    tasas = sorted(float(f["rx_pps"]) for f in vs if f.get("rx_pps") is not None)
    return {
        "session_id": sid, "host": host, "attack_type": vs[0].get("attack_type"),
        "inicio_s": t0, "dur_s": float(vs[-1]["t_rel"]) - t0 + VENTANA_S, "ventanas": len(vs),
        "detectado": bool(alarmas), "latencia_s": (alarmas[0] - t0) if alarmas else None,
        "frac_ventanas": len(alarmas) / len(vs),
        "rx_pps_mediano": tasas[len(tasas) // 2] if tasas else None,
    }


def falsas_alarmas(filas: Iterable[dict], max_hueco_s: float = 4.0) -> Dict[str, float]:
    """Ventanas y episodios de falsa alarma sobre ventanas normales, y sus
    tasas por hora de tráfico de un puerto."""
    n_norm = ventanas_fp = episodios = 0
    for _, serie in _series(filas).items():
        previo_t = None
        for f in serie:
            if int(f["label"]) != 0:
                previo_t = None
                continue
            n_norm += 1
            if f["alarma"]:
                ventanas_fp += 1
                t = float(f["t_rel"])
                if previo_t is None or t - previo_t > max_hueco_s:
                    episodios += 1
                previo_t = t
            else:
                previo_t = None
    horas = n_norm * VENTANA_S / 3600.0
    return {"ventanas_normales": n_norm, "horas_puerto": horas, "ventanas_fp": ventanas_fp,
            "episodios_fp": episodios,
            "ventanas_fp_por_hora": ventanas_fp / horas if horas else 0.0,
            "episodios_fp_por_hora": episodios / horas if horas else 0.0}


def resumen(evs: List[dict]) -> Dict[str, Optional[float]]:
    """% detectados y latencias (mediana, p90, máx) de una lista de eventos."""
    if not evs:
        return {"eventos": 0, "detectados": 0, "frac_detectados": None, "latencia_mediana_s": None,
                "latencia_p90_s": None, "latencia_max_s": None}
    lat = sorted(e["latencia_s"] for e in evs if e["detectado"])

    def q(p):
        return percentil(lat, 100 * p) if lat else None
    return {"eventos": len(evs), "detectados": len(lat), "frac_detectados": len(lat) / len(evs),
            "latencia_mediana_s": q(0.5), "latencia_p90_s": q(0.9),
            "latencia_max_s": lat[-1] if lat else None}
