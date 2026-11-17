"""
Defensor (app Ryu, Parte 3). Corre junto al reenvío y al colector:

    ryu-manager pgucc.ryu_apps.reenvio pgucc.ryu_apps.colector pgucc.ryu_apps.defensor

Escucha `EventoMuestras` del colector: cada respuesta de port stats de un leaf,
con las MISMAS líneas que se graban en port_stats.jsonl. Por eso lo que decide
aquí se puede reproducir exactamente con `pgucc reproducir`.

Solo actúa si la señal de la sesión trae `defensa` (modo y servidores
protegidos). Por sesión:
  contadores → ventanas_vivo → detectores (los 4 modelos de final/) → motor
y escribe en la carpeta de la sesión `decisiones.jsonl`:
  {"tipo": "ventana", ts, host, puntajes, alarmas}   una por puerto y ciclo
  {"tipo": "evento",  ...evento del motor...}          alerta / bloqueo / protegido
  {"tipo": "ciclo",   ts, dpid, ventanas, ms}           costo de procesar la respuesta
  {"tipo": "inicio" | "error", ...}

Los bloqueos (modo bloquear) se aplican con OFPFlowMod en el incremento 3.4.
"""

import json
import os
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

from pgucc import composicion
from pgucc.ryu_apps.colector import EventoMuestras

ARCHIVO = "decisiones.jsonl"


class Defensor(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.raiz = os.environ.get("PGUCC_DATOS", "datos")
        self.dps = {}
        self._sid = None
        self._archivo = None
        self._cache = {}
        # Importar sklearn/numpy y cargar los modelos tarda ~1 s: se hace AQUÍ, al
        # arrancar, porque Ryu corre en un solo hilo cooperativo y hacerlo al
        # empezar una sesión atrasaba las respuestas del colector (bitácora, 18).
        try:
            t0 = time.perf_counter()
            from pgucc.defensa import detectores as D
            pr = composicion.protocolo()
            de = composicion.defensa()
            self._final = os.path.join(composicion.carpeta_modelos(pr.dataset), "final")
            self._umbrales = D.leer_umbrales(os.path.join(composicion.carpeta_defensa(pr.dataset),
                                                          "umbrales.json"))
            D.cargar(self._final, de, self._umbrales, cache=self._cache)
            self.logger.info("Defensor: listo; modelos %s cargados en %.0f ms (actúa solo en "
                             "sesiones con defensa)", sorted(self._cache),
                             (time.perf_counter() - t0) * 1000)
        except Exception:  # noqa: BLE001 — sin modelos no defiende, pero no tumba al controlador
            self.logger.exception("Defensor: no se pudieron cargar los modelos; queda inactivo")

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _estado(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.dps[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.dps.pop(dp.id, None)

    @set_ev_cls(EventoMuestras)
    def _muestras(self, ev):
        s = ev.senal
        if not s or "defensa" not in s:
            self._cerrar()
            return
        if s["session_id"] != self._sid:
            self._cerrar()
            if not self._abrir(s):
                return
        if self._archivo is None:
            return
        t0 = time.perf_counter()
        try:
            from pgucc.defensa import reproducir
            filas = [f for f in (self.ventanas.alimentar(m) for m in ev.lineas) if f]
            eventos, registro = reproducir.decidir(filas, self.dets, self.motor)
        except Exception as e:  # noqa: BLE001 — el defensor nunca debe tumbar al controlador
            self.logger.exception("defensor: error procesando la respuesta")
            self._escribir({"tipo": "error", "ts": time.time(), "error": repr(e)})
            return
        ms = (time.perf_counter() - t0) * 1000.0
        for r in registro:
            self._escribir(dict(r, tipo="ventana"))
        for e in eventos:
            self._escribir(dict(e, tipo="evento"))
            if e["evento"] == "bloqueo":
                self.logger.info("defensor: BLOQUEO %s %s %s por %.0f s (%s)", e["host"], e["vista"],
                                 e["protocolos"], e["duracion_s"],
                                 "aplicado" if e["aplicar"] else "solo observado")
                if e["aplicar"]:
                    self._aplicar(e)
        self._escribir({"tipo": "ciclo", "ts": time.time(), "dpid": ev.dpid,
                        "ventanas": len(registro), "ms": round(ms, 2)})

    # --- sesión ---------------------------------------------------------------

    def _abrir(self, s):
        from pgucc.defensa import detectores as D
        from pgucc.defensa.ventanas_vivo import Ventanas
        from pgucc.nucleo.motor import Motor
        carpeta = os.path.join(self.raiz, s["carpeta"])
        self._sid = s["session_id"]
        try:
            self._archivo = open(os.path.join(carpeta, ARCHIVO), "a", buffering=1)
        except OSError as e:
            self.logger.error("defensor: no se pudo abrir %s: %s", carpeta, e)
            self._archivo = None
            return False
        try:
            t0 = time.perf_counter()
            de = composicion.defensa()._replace(modo=s["defensa"]["modo"])
            self.dets = D.cargar(self._final, de, self._umbrales, cache=self._cache)
            self.motor = Motor(de, s["defensa"].get("protegidos", []))
            self.ventanas = Ventanas()
            carga_ms = (time.perf_counter() - t0) * 1000.0
        except Exception as e:  # noqa: BLE001
            self.logger.exception("defensor: no se pudieron cargar los modelos")
            self._escribir({"tipo": "error", "ts": time.time(), "error": repr(e)})
            self._archivo.close()
            self._archivo = None
            return False
        self._escribir({"tipo": "inicio", "ts": time.time(), "session_id": self._sid,
                        "modo": de.modo, "protegidos": sorted(self.motor.protegidos),
                        "modelos": {v: {"carpeta": p.modelo, "umbral": self.dets[v].umbral,
                                        "confirmar": p.confirmar, "bloquear": list(p.bloquear)}
                                    for v, p in de.vistas.items()},
                        "carga_ms": round(carga_ms, 1)})
        self.logger.info("defensor: sesión %s, modo %s, protegidos %s (modelos en %.0f ms)",
                         self._sid, de.modo, sorted(self.motor.protegidos), carga_ms)
        return True

    def _cerrar(self):
        if self._archivo is not None:
            try:
                self._archivo.close()
            except OSError:
                pass
            self.logger.info("defensor: fin de %s", self._sid)
        self._archivo = None
        self._sid = None

    def _escribir(self, d):
        if self._archivo is None:
            return
        try:
            self._archivo.write(json.dumps(d, ensure_ascii=False) + "\n")
        except (OSError, ValueError) as e:
            self.logger.error("defensor: no se pudo escribir: %s", e)

    # --- bloqueo (3.4) -----------------------------------------------------------

    def _aplicar(self, e):
        self.logger.warning("defensor: el bloqueo real llega en el incremento 3.4 (%s)", e["host"])
