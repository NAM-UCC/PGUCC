"""
Colector de port stats (app Ryu, corre junto al reenvío).

Cada 2 s pide `OFPPortStatsRequest` a los leaf: es la misma petición que hará
el defensor en la Parte 3, así las features se miden igual al entrenar y al
defender. Siempre pide; solo ESCRIBE cuando hay una sesión activa:

    datos/sesion_activa.json  ->  datos/<carpeta>/port_stats.jsonl

Solo se escriben los puertos de borde (los que tienen un host), con
`ts = time.time()` al recibir la respuesta. La señal la crea y borra el
grabador (pgucc.adaptadores.senal_archivo); si caduca (`expira_ts`) se deja de
escribir aunque nadie la borre.

Uso (contenedor controller):
    ryu-manager pgucc.ryu_apps.reenvio pgucc.ryu_apps.colector
Variables de entorno: PGUCC_TOPOLOGIA, PGUCC_DATOS.
"""

import json
import os
import time

from ryu.base import app_manager
from ryu.controller import event, ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3

from pgucc.adaptadores import yaml_archivo
from pgucc.nucleo import captura as C


class EventoMuestras(event.EventBase):
    """Una respuesta de port stats de un leaf, ya convertida en las MISMAS
    líneas que se graban en port_stats.jsonl (mismo ts). La escucha el defensor
    (Parte 3), así lo que decide en vivo es reproducible desde lo grabado."""

    def __init__(self, dpid, lineas, senal):
        super().__init__()
        self.dpid, self.lineas, self.senal = dpid, lineas, senal


class Colector(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _EVENTS = [EventoMuestras]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        topo = yaml_archivo.cargar_topologia(
            os.environ.get("PGUCC_TOPOLOGIA", "red/topologia_12.yaml"))
        self.leaves = set(topo.leaves)
        self.bordes = {k: (h.nombre, h.iface) for k, h in topo.bordes().items()}
        self.raiz = os.environ.get("PGUCC_DATOS", "datos")
        self.ruta_senal = os.path.join(self.raiz, C.ARCHIVO_SENAL)
        self.dps = {}
        self._sid = None
        self._archivo = None
        self._firma = None            # (inode, mtime) de la señal ya leída
        self._senal = None
        self.logger.info("Colector: %d puertos de borde en leaves %s, señal %s",
                         len(self.bordes), sorted(self.leaves), self.ruta_senal)
        self._hilo = hub.spawn(self._bucle)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _estado(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER and dp.id in self.leaves:
            self.dps[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.dps.pop(dp.id, None)

    def _bucle(self):
        while True:
            try:
                self._actualizar_senal()
                for dp in list(self.dps.values()):
                    p = dp.ofproto_parser
                    dp.send_msg(p.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
            except Exception:  # noqa: BLE001 — el bucle no debe morir nunca
                self.logger.exception("colector: error en la vuelta")
            hub.sleep(C.PERIODO_S)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _respuesta(self, ev):
        ts = time.time()
        self._actualizar_senal()
        dpid = ev.msg.datapath.id
        lineas = []
        for st in ev.msg.body:
            borde = self.bordes.get((dpid, st.port_no))
            if borde is None:
                continue
            c = {"rx_pkts": st.rx_packets, "rx_bytes": st.rx_bytes,
                 "tx_pkts": st.tx_packets, "tx_bytes": st.tx_bytes,
                 "rx_drop": st.rx_dropped, "tx_drop": st.tx_dropped,
                 "rx_errs": st.rx_errors, "tx_errs": st.tx_errors}
            lineas.append(C.linea_port_stats(ts, dpid, st.port_no, borde[0], borde[1], c))
        if self._archivo is not None:
            try:
                for linea in lineas:
                    self._archivo.write(json.dumps(linea) + "\n")
            except (OSError, ValueError) as e:
                self.logger.error("colector: no se pudo escribir: %s", e)
                self._cerrar()
        vigente = self._senal if C.senal_vigente(self._senal, ts) else None
        self.send_event_to_observers(EventoMuestras(dpid, lineas, vigente))

    # --- señal ----------------------------------------------------------------

    def _actualizar_senal(self):
        try:
            st = os.stat(self.ruta_senal)
        except OSError:
            self._firma = self._senal = None
            self._cerrar()
            return
        firma = (st.st_ino, st.st_mtime_ns)
        if firma != self._firma:
            self._firma = firma
            try:
                with open(self.ruta_senal) as f:
                    self._senal = json.load(f)
            except (OSError, ValueError):
                self._senal = None
        if not C.senal_vigente(self._senal, time.time()):
            self._cerrar()
            return
        if self._senal["session_id"] != self._sid:
            self._cerrar()
            self._abrir(self._senal)

    def _abrir(self, s):
        carpeta = os.path.join(self.raiz, s["carpeta"])
        try:
            os.makedirs(carpeta, exist_ok=True)
            self._archivo = open(os.path.join(carpeta, C.ARCHIVO_STATS), "a", buffering=1)
            self._sid = s["session_id"]
            self.logger.info("colector: grabando %s en %s", self._sid, carpeta)
        except OSError as e:
            self.logger.error("colector: no se pudo abrir %s: %s", carpeta, e)
            self._archivo = self._sid = None

    def _cerrar(self):
        if self._archivo is not None:
            try:
                self._archivo.close()
            except OSError:
                pass
            self.logger.info("colector: fin de %s", self._sid)
        self._archivo = self._sid = None
