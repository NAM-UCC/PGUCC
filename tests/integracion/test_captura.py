"""Integración de la captura (contenedor mininet, con el controlador y el colector arriba):
    docker compose exec mininet python3 -m unittest tests.integracion.test_captura -v

Criterio del incremento 1.4:
- port_stats.jsonl trae una muestra cada 2 ± 0,5 s en los 12 puertos de borde;
- los contadores coinciden con `ovs-ofctl dump-ports` (control cruzado: prueba
  que el colector no confunde puertos ni switches);
- tcpdump graba en cada borde lo que pasa por él (h1 -> h5: s21-eth3 y s22-eth3).
"""

import json
import os
import re
import shutil
import subprocess
import time
import unittest

try:
    from mininet.log import setLogLevel
    from pgucc import composicion
    from pgucc.adaptadores.sistema import AlmacenArchivos
except ImportError:              # fuera del contenedor
    composicion = None

# Tolerancia del control cruzado: entre la última muestra y dump-ports pueden
# colarse unos pocos paquetes de fondo (LLDP del controlador, IPv6 de los hosts).
TOL_PKTS = 6
N_PINGS = 300

_RE_RX = re.compile(r"port\s+(\d+):\s+rx\s+pkts=(\d+),\s+bytes=(\d+)")
_RE_TX = re.compile(r"tx\s+pkts=(\d+),\s+bytes=(\d+)")


def dump_ports(sw):
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", sw],
                         capture_output=True, text=True, timeout=5).stdout
    res, actual = {}, None
    for linea in out.splitlines():
        m = _RE_RX.search(linea)
        if m:
            actual = int(m.group(1))
            res[actual] = {"rx_pkts": int(m.group(2)), "rx_bytes": int(m.group(3))}
            continue
        m = _RE_TX.search(linea)
        if m and actual is not None:
            res[actual].update(tx_pkts=int(m.group(1)), tx_bytes=int(m.group(2)))
            actual = None
    return res


@unittest.skipIf(composicion is None, "solo dentro del contenedor mininet")
class TestCaptura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setLogLevel("warning")
        cls.topo = composicion.topologia()
        cls.sid = "integracion-captura-{}".format(int(time.time()))
        cls.carpeta = composicion.carpeta_sesion("integracion", cls.sid)
        cls.red = composicion.red()
        cls.red.iniciar()
        cls.almacen = AlmacenArchivos(cls.carpeta, dueno_de=composicion.DATOS)
        cls.grab = composicion.grabador(cls.carpeta, cls.sid, cls.almacen, cls.topo, 120)
        try:
            cls.grab.iniciar()
            # tráfico conocido: h1 -> h5 (leaves distintos)
            cls.red.nodo("h1").cmd("ping -c {} -i 0.01 -q 10.1.1.5".format(N_PINGS))
            time.sleep(5)                      # 2 muestras más después del tráfico
            cls.ultima = cls._ultima_por_puerto()
            cls.dump = {sw: dump_ports(sw) for sw in ("s21", "s22", "s23")}
            time.sleep(1)
        finally:
            cls.grab.detener()
            cls.almacen.cerrar()
            cls.red.detener()
        with open(os.path.join(cls.carpeta, "captura.json")) as f:
            cls.captura = json.load(f)

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("PGUCC_CONSERVAR") != "1":
            shutil.rmtree(os.path.join(composicion.DATOS, "lotes", "integracion"),
                          ignore_errors=True)

    @classmethod
    def _ultima_por_puerto(cls):
        ult = {}
        with open(os.path.join(cls.carpeta, "port_stats.jsonl")) as f:
            for linea in f:
                x = json.loads(linea)
                ult[(x["dpid"], x["port"])] = x
        return ult

    def test_muestreo_cada_2s_en_los_12_bordes(self):
        ps = self.captura["port_stats"]
        self.assertEqual(len(ps["puertos"]), 12)
        self.assertTrue(ps["ok"], json.dumps(ps, indent=1))

    def test_control_cruzado_con_dump_ports(self):
        for (dpid, port), h in self.topo.bordes().items():
            col = self.ultima[(dpid, port)]
            ref = self.dump[h.switch][port]
            for k in ("rx_pkts", "tx_pkts"):
                self.assertLessEqual(abs(ref[k] - col[k]), TOL_PKTS,
                                     "{} {}: dump-ports {} vs colector {}".format(
                                         h.iface, k, ref[k], col[k]))
        # y el tráfico de prueba está donde debe
        h1 = self.ultima[(21, 3)]
        self.assertGreaterEqual(h1["rx_pkts"], N_PINGS)       # lo que h1 envía
        self.assertGreaterEqual(h1["tx_pkts"], N_PINGS)       # las respuestas

    def test_pcap_en_todos_los_bordes(self):
        pc = self.captura["pcap"]
        self.assertTrue(pc["ok"], json.dumps(pc, indent=1))
        self.assertEqual(pc["descartados_kernel"], 0)
        por = pc["interfaces"]
        self.assertEqual(len(por), 12)
        for iface in ("s21-eth3", "s22-eth3"):
            self.assertGreaterEqual(por[iface]["capturados"], 2 * N_PINGS, iface)
        self.assertLess(por["s23-eth3"]["capturados"], N_PINGS)   # h9 no participó

    def test_captura_ok(self):
        self.assertEqual(self.captura["estado"], "ok", json.dumps(self.captura, indent=1))


if __name__ == "__main__":
    unittest.main()
