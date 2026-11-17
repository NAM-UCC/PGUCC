"""
Caso de uso: ejecutar UNA sesión de un plan.

Recibe todo por parámetro (puertos): no sabe de Mininet, tcpdump ni archivos.
Viene de proyecto-grado/generador/ejecutor.py; las garantías se mantienen:

- Cada evento se lanza a su hora, un proceso por fuente (así "varias fuentes"
  y "una fuente que muere" se tratan por separado).
- Lo detiene el ejecutor al llegar su fin -> `fin_programado`; si termina antes
  -> `proceso_murio`; si no arranca -> `fallo_arranque`.
- Pase lo que pase (error, Ctrl+C) se mata todo, se para la grabación y la red
  y se escribe sesion.json. Un segundo Ctrl+C durante la limpieza se ignora.

Cambios de PGUCC:
- Vigilante de lag: si la VM se congela más de 3 s la sesión queda `anomala`.
- La etiqueta de inicio lleva la hora del lanzamiento (no la del chequeo de
  arranque 0,3 s después) y todas las fuentes de un evento se lanzan juntas.
- El `timeout` de seguridad es la duración + 3 s, para que sea el ejecutor (y
  no el timeout) quien detenga el proceso a su hora exacta.
"""

import signal
import sys
import time
from typing import Callable, Dict, NamedTuple, Optional

from pgucc.nucleo import etiquetas as E
from pgucc.nucleo.huella import huella
from pgucc.nucleo.plan import Plan
from pgucc.nucleo.topologia import Topologia
from pgucc.nucleo.vigilante import Vigilante

PERIODO_S = 0.25            # vuelta del bucle de vigilancia
ESPERA_ARRANQUE_S = 0.3     # para detectar un arranque fallido
MARGEN_TIMEOUT_S = 3        # timeout de seguridad = duración + margen
RC_OK = (0, 124, 143, -15)  # salidas que no son "fallo de arranque"

COMPLETA = "completa"
ANOMALA = "anomala"
INTERRUMPIDA = "interrumpida"
FALLIDA = "fallida"


class Resultado(NamedTuple):
    session_id: str
    estado: str
    lag_max_s: float
    carpeta: str


class _Corriendo(NamedTuple):
    proceso: object
    meta: E.Proceso
    fin_ts: float


def session_id(plan: Plan, ts: float) -> str:
    return "{}-{}".format(plan.plan_id, time.strftime("%Y%m%d-%H%M%S", time.localtime(ts)))


def ejecutar_sesion(plan: Plan, topo: Topologia, red, lanzador, grabador, almacen, reloj,
                    meta: Optional[Dict] = None, log: Callable[[str], None] = None,
                    umbral_lag_s: float = None) -> Resultado:
    """Ejecuta la sesión y devuelve su resultado. Relanza KeyboardInterrupt
    (después de cerrar limpio) para que quien llame detenga el lote."""
    log = log or _log
    meta = dict(meta or {})
    sid = meta.get("session_id") or session_id(plan, reloj.ahora())
    vig = Vigilante() if umbral_lag_s is None else Vigilante(umbral_lag_s)
    h = huella(plan)
    almacen.escribir_json("plan.json", dict(plan.a_dict(), huella=h))
    etq = E.Etiquetador(plan.roles, almacen.jsonl("etiquetas.jsonl"))

    estado = FALLIDA
    error = None
    inicio_ts = fin_ts = 0.0
    corriendo = {}
    servidores = []
    red_arriba = False
    try:
        red.iniciar()
        red_arriba = True
        servidores = [lanzador.lanzar(s.host, s.cmd, plan.duracion_s + MARGEN_TIMEOUT_S)
                      for s in plan.servidores]
        grabador.iniciar()
        inicio_ts = reloj.ahora()
        etq.inicio_sesion(inicio_ts)
        _calendario(plan, lanzador, etq, reloj, vig, corriendo, inicio_ts)
        estado = ANOMALA if vig.anomala else COMPLETA
    except KeyboardInterrupt:
        log("Ctrl+C: cerrando la sesión {}, espera...".format(sid))
        estado = INTERRUMPIDA
    except Exception as e:  # noqa: BLE001
        error = "{}: {}".format(type(e).__name__, e)
        log("sesión {} fallida: {}".format(sid, error))
        estado = FALLIDA
    finally:
        previo = _ignorar_sigint()
        try:
            fin_ts = reloj.ahora()
            _limpiar(plan, lanzador, grabador, red, etq, corriendo, servidores,
                     red_arriba, reloj, log)
            almacen.escribir_json("sesion.json", _sesion_json(
                sid, plan, topo, h, meta, inicio_ts, fin_ts, estado, vig, error))
            almacen.cerrar()
        finally:
            _restaurar_sigint(previo)

    if estado == INTERRUMPIDA:
        raise KeyboardInterrupt
    return Resultado(sid, estado, round(vig.lag_max_s, 3), almacen.carpeta)


# --- calendario ---------------------------------------------------------------

def _calendario(plan, lanzador, etq, reloj, vig, corriendo, inicio_ts):
    # El lag se mide sobre la vuelta COMPLETA (no solo el dormir): en la prueba
    # del 2026-11-16 la VM se congeló 64 s fuera del dormir y no se detectó.
    pendientes = sorted(plan.eventos, key=lambda e: e.inicio_s)
    fin_sesion = inicio_ts + plan.duracion_s
    vuelta = reloj.ahora()
    while True:
        esperado = 0.0
        ahora = reloj.ahora()
        while pendientes and inicio_ts + pendientes[0].inicio_s <= ahora:
            _lanzar_evento(pendientes.pop(0), lanzador, etq, reloj, corriendo, inicio_ts)
            esperado += ESPERA_ARRANQUE_S
        _vigilar(corriendo, etq, reloj)
        if reloj.ahora() >= fin_sesion and not pendientes:
            return
        reloj.dormir(PERIODO_S)
        siguiente = reloj.ahora()
        vig.registrar(vuelta, siguiente, PERIODO_S + esperado)
        vuelta = siguiente


def _lanzar_evento(ev, lanzador, etq, reloj, corriendo, inicio_ts):
    dur = ev.fin_s - ev.inicio_s
    lanzados = []
    for src in ev.sources:
        ts = reloj.ahora()
        p = lanzador.lanzar(src, ev.cmd, dur + MARGEN_TIMEOUT_S)
        lanzados.append((src, ts, p))
    reloj.dormir(ESPERA_ARRANQUE_S)
    for src, ts, p in lanzados:
        meta = E.Proceso("{}:{}".format(ev.evento_id, src), ev.kind, (src,), ev.targets,
                         ev.evento_id, attack_type=ev.attack_type,
                         traffic_type=ev.traffic_type, rate_pps=ev.rate_pps, pid=p.pid)
        rc = p.poll()
        if rc is not None and rc not in RC_OK:
            etq.fallo_arranque(reloj.ahora(), meta)
            continue
        etq.proceso_inicio(ts, meta)
        corriendo[meta.id] = _Corriendo(p, meta, inicio_ts + ev.fin_s)


def _vigilar(corriendo, etq, reloj):
    for pid in list(corriendo):
        c = corriendo[pid]
        rc = c.proceso.poll()
        ahora = reloj.ahora()
        if rc is None:
            if ahora >= c.fin_ts:
                c.proceso.matar()
                etq.proceso_fin(reloj.ahora(), pid)
                del corriendo[pid]
            continue
        if ahora < c.fin_ts - PERIODO_S:
            etq.proceso_murio(ahora, pid)
        else:
            etq.proceso_fin(ahora, pid)
        del corriendo[pid]


# --- cierre -------------------------------------------------------------------

def _limpiar(plan, lanzador, grabador, red, etq, corriendo, servidores, red_arriba, reloj, log):
    """Cada paso es independiente: si uno falla, los demás corren igual."""
    for pid, c in list(corriendo.items()):
        _seguro(c.proceso.matar, log, "matar proceso")
        etq.proceso_fin(reloj.ahora(), pid)
    corriendo.clear()
    for p in servidores:
        _seguro(p.matar, log, "matar servidor")
    _seguro(grabador.detener, log, "grabador.detener")
    etq.fin_sesion(reloj.ahora())
    if red_arriba:
        _seguro(lambda: lanzador.limpiar(list(plan.roles)), log, "limpiar hosts")
    _seguro(red.detener, log, "red.detener")


def _seguro(f, log, que):
    try:
        f()
    except Exception as e:  # noqa: BLE001
        log("{} falló: {}".format(que, e))


def _sesion_json(sid, plan, topo, h, meta, inicio_ts, fin_ts, estado, vig, error):
    d = {
        "session_id": sid, "plan_id": plan.plan_id, "lote": plan.lote, "huella": h,
        "origen": meta.get("origen", "automatico"),
        "defensa_activa": bool(meta.get("defensa_activa", False)),
        "experimento_sha256": meta.get("experimento_sha256", ""),
        "inicio_ts": round(inicio_ts, 3), "fin_ts": round(fin_ts, 3),
        "estado": estado, "lag_max_s": round(vig.lag_max_s, 3), "lags": vig.eventos,
        "hosts": {x.nombre: {"ip": x.ip, "mac": x.mac, "dpid": topo.dpid(x.switch),
                             "port": x.puerto, "iface": x.iface} for x in topo.hosts},
    }
    for k in ("defensa_modo", "protegidos"):       # Parte 3
        if k in meta:
            d[k] = meta[k]
    if error:
        d["error"] = error
    return d


def _ignorar_sigint():
    try:
        return signal.signal(signal.SIGINT, lambda *_: _log("limpiando, no interrumpas..."))
    except ValueError:          # fuera del hilo principal
        return None


def _restaurar_sigint(previo):
    if previo is not None:
        signal.signal(signal.SIGINT, previo)


def _log(msg):
    print("[sesion] " + msg, file=sys.stderr, flush=True)
