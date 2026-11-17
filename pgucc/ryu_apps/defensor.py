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

Bloqueo (modo bloquear): una regla por protocolo en el leaf PROPIO donde está
conectado el atacante (modelo de amenaza, docs/PLAN_PARTE3.md §0.1):

    tabla 0 · prioridad 1000 (> reenvío) · in_port = P · IPv4 [· ip_proto] → sin acciones (DROP)
    hard_timeout = duración del bloqueo · cookie = COOKIE · avisa al vencer

Al vencer, el switch manda FlowRemoved con cuántos paquetes descartó: queda en
decisiones.jsonl como {"tipo": "regla", "accion": "vencida", ...}. Al cerrar
la sesión y al conectarse un switch se borran las reglas con COOKIE que queden.
"""

import json
import os
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

from pgucc import composicion
from pgucc.adaptadores import yaml_archivo
from pgucc.ryu_apps.colector import EventoMuestras

ARCHIVO = "decisiones.jsonl"
PRIORIDAD = 1000                       # el reenvío usa hasta 100
COOKIE = 0x5047554343000000            # "PGUCC": marca las reglas del defensor
MASCARA = 0xFFFFFFFFFF000000
IP_PROTO = {"tcp": 6, "udp": 17, "icmp": 1}


class Defensor(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.raiz = os.environ.get("PGUCC_DATOS", "datos")
        self.dps = {}
        topo = yaml_archivo.cargar_topologia(os.environ.get("PGUCC_TOPOLOGIA", "red/topologia_12.yaml"))
        self.ubicacion = {h.nombre: (dpid, port) for (dpid, port), h in topo.bordes().items()}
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
            self._limpiar([dp])                 # reglas de una corrida anterior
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
            self._limpiar(list(self.dps.values()))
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

    # --- bloqueo ----------------------------------------------------------------

    def _aplicar(self, e):
        ub = self.ubicacion.get(e["host"])
        dp = self.dps.get(ub[0]) if ub else None
        if dp is None:
            self.logger.error("defensor: no hay switch conectado para %s %s", e["host"], ub)
            self._escribir({"tipo": "error", "ts": time.time(),
                            "error": "sin switch para {} {}".format(e["host"], ub)})
            return
        ofp, parser = dp.ofproto, dp.ofproto_parser
        segundos = max(1, int(round(e["duracion_s"])))
        for proto in e["protocolos"]:
            campos = {"in_port": ub[1], "eth_type": 0x0800}
            if proto != "ip":
                campos["ip_proto"] = IP_PROTO[proto]
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, table_id=0, cookie=COOKIE, priority=PRIORIDAD,
                match=parser.OFPMatch(**campos), instructions=[], hard_timeout=segundos,
                flags=ofp.OFPFF_SEND_FLOW_REM))
        self._escribir({"tipo": "regla", "accion": "instalada", "ts": time.time(), "host": e["host"],
                        "vista": e["vista"], "dpid": ub[0], "port": ub[1],
                        "protocolos": list(e["protocolos"]), "hard_timeout": segundos})

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _vencida(self, ev):
        m = ev.msg
        if m.cookie & MASCARA != COOKIE:
            return
        campos = dict(m.match.items())
        host = next((h for h, u in self.ubicacion.items()
                     if u == (m.datapath.id, campos.get("in_port"))), None)
        motivo = {m.datapath.ofproto.OFPRR_HARD_TIMEOUT: "hard_timeout",
                  m.datapath.ofproto.OFPRR_DELETE: "borrada"}.get(m.reason, str(m.reason))
        self._escribir({"tipo": "regla", "accion": "vencida", "ts": time.time(), "host": host,
                        "dpid": m.datapath.id, "port": campos.get("in_port"),
                        "ip_proto": campos.get("ip_proto"), "motivo": motivo,
                        "duracion_s": m.duration_sec, "paquetes_descartados": m.packet_count,
                        "bytes_descartados": m.byte_count})

    def _limpiar(self, dps):
        """Borra las reglas del defensor (COOKIE) que queden en los switches."""
        for dp in dps:
            ofp, parser = dp.ofproto, dp.ofproto_parser
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE, cookie=COOKIE,
                cookie_mask=MASCARA, out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                match=parser.OFPMatch()))
