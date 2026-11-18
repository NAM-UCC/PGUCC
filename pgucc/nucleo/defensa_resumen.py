"""
Agregado de la evaluación del defensor (3.7), puro.

Entrada: por sesión, la evaluación de nucleo.defensa_eval.evaluar (con los
eventos que el defensor decidió EN VIVO) y, si existe, la mitigación medida en
los pcap (pgucc mitigacion). Salida: por vista y en total,
- % de ataques detectados y bloqueados,
- tiempos de detección y de bloqueo (mediana y p90),
- paquetes del ataque que llegan a la víctima (antes y después del bloqueo),
- falsos bloqueos por rol y por hora de puerto,
- bloqueos "de otra familia" (bitácora 20) y avisos sobre servidores protegidos,
con intervalos al 95 % por bootstrap de SESIONES (nucleo.estadistica).
"""

from collections import defaultdict
from typing import Dict, List

from pgucc.nucleo import estadistica as E

PUERTOS = 12
VENTANA_S = 2.0


def _mediana(xs):
    return E.percentil(xs, 50) if xs else None


def _p90(xs):
    return E.percentil(xs, 90) if xs else None


def metricas(sesiones: List[dict]) -> dict:
    """sesiones = [{"evaluacion": ..., "mitigacion": [...] | None, "dur_s": float}]."""
    ataques = [a for s in sesiones for a in s["evaluacion"]["ataques"]]
    out = {"sesiones": len(sesiones), "ataques": len(ataques), "por_vista": {}}
    grupos = defaultdict(list)
    for a in ataques:
        grupos[a["vista"]].append(a)
    grupos["total"] = ataques
    for v, xs in sorted(grupos.items()):
        td = [a["t_deteccion_s"] for a in xs if a["detectado"]]
        tb = [a["t_bloqueo_s"] for a in xs if a["bloqueado"]]
        out["por_vista"][v] = {
            "ataques": len(xs), "detectados": len(td), "bloqueados": len(tb),
            "frac_detectados": len(td) / len(xs) if xs else None,
            "frac_bloqueados": len(tb) / len(xs) if xs else None,
            "t_deteccion_mediana_s": _mediana(td), "t_deteccion_p90_s": _p90(td),
            "t_bloqueo_mediana_s": _mediana(tb), "t_bloqueo_p90_s": _p90(tb),
            "t_bloqueo_max_s": max(tb) if tb else None,
            "ya_bloqueados": sum(1 for a in xs if a.get("ya_bloqueado")),
            "bloqueo_de_otra_vista": sum(1 for a in xs if a["bloqueado"] and a.get("vista_bloqueo")
                                         and a["vista_bloqueo"] != a["vista"]),
        }
    # Mitigación (paquetes que llegan a la víctima).
    mit = [m for s in sesiones for m in (s.get("mitigacion") or [])]
    if mit:
        env = sum(m["enviados_antes"] + m["enviados_despues"] for m in mit)
        lle = sum(m["llegados_antes"] + m["llegados_despues"] for m in mit)
        env_d = sum(m["enviados_despues"] for m in mit)
        lle_d = sum(m["llegados_despues"] for m in mit)
        out["mitigacion"] = {"ataques": len(mit), "enviados": env, "llegados": lle,
                             "frac_llega_total": lle / env if env else None,
                             "enviados_tras_bloqueo": env_d, "llegados_tras_bloqueo": lle_d,
                             "frac_llega_tras_bloqueo": lle_d / env_d if env_d else None}
    # Falsos bloqueos.
    horas = sum(s["dur_s"] for s in sesiones) * PUERTOS / 3600.0
    fb = [f for s in sesiones for f in s["evaluacion"]["falsos_bloqueos"]]
    por_rol = defaultdict(int)
    for f in fb:
        por_rol[f["rol"]] += 1
    out["falsos_bloqueos"] = {"total": len(fb), "por_rol": dict(por_rol), "horas_puerto": horas,
                              "por_hora_puerto": len(fb) / horas if horas else None,
                              "sobre_legitimos": por_rol.get("legítimo", 0) + por_rol.get("ocioso", 0),
                              "segundos_bloqueados": sum(f["duracion_s"] for f in fb)}
    pr = [p for s in sesiones for p in s["evaluacion"]["protegidos"]]
    out["protegidos"] = {"avisos": len(pr), "durante_ataque": sum(1 for p in pr if p["durante_ataque"])}
    return out


def con_intervalos(sesiones: List[dict], n: int = 2000, semilla: int = 0) -> dict:
    """metricas() + intervalos al 95 % por bootstrap de sesiones para la
    fracción de ataques bloqueados, el tiempo de bloqueo mediano (por vista y
    total), los falsos bloqueos por hora y la fracción del ataque que llega."""
    base = metricas(sesiones)
    idx = list(range(len(sesiones)))
    muestras = defaultdict(list)
    for r in E.remuestreos([str(i) for i in idx], n, semilla):
        m = metricas([sesiones[int(i)] for i in r])
        for v, x in m["por_vista"].items():
            if x["frac_bloqueados"] is not None:
                muestras[(v, "frac_bloqueados")].append(x["frac_bloqueados"])
            if x["t_bloqueo_mediana_s"] is not None:
                muestras[(v, "t_bloqueo_mediana_s")].append(x["t_bloqueo_mediana_s"])
        if m["falsos_bloqueos"]["por_hora_puerto"] is not None:
            muestras[("total", "falsos_por_hora")].append(m["falsos_bloqueos"]["por_hora_puerto"])
        if m.get("mitigacion") and m["mitigacion"]["frac_llega_total"] is not None:
            muestras[("total", "frac_llega_total")].append(m["mitigacion"]["frac_llega_total"])
    ic: Dict[str, dict] = {}
    for (v, k), xs in muestras.items():
        ic.setdefault(v, {})[k] = E.intervalo(xs)
    base["ic95"] = ic
    base["n_bootstrap"] = n
    return base
