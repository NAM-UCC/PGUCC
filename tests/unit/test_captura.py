"""Captura (1.4): reglas puras, grabador compuesto y señal al colector (sin red)."""

import json
import os
import shutil
import tempfile
import unittest

from pgucc.adaptadores.grabador_compuesto import GrabadorCompuesto
from pgucc.adaptadores.senal_archivo import SenalColectorArchivo
from pgucc.nucleo import captura as C

BORDES = {(21, 3): "s21-eth3", (21, 4): "s21-eth4"}


def muestra(ts, dpid=21, port=3, rx=0, tx=0):
    return C.linea_port_stats(ts, dpid, port, "h", "i", {
        "rx_pkts": rx, "rx_bytes": rx * 100, "tx_pkts": tx, "tx_bytes": tx * 100})


class TestSenal(unittest.TestCase):
    def test_vigente(self):
        s = C.senal("x-1", "lotes/a/sesiones/x-1", 100.0, 500.0)
        self.assertTrue(C.senal_vigente(s, 499.9))
        self.assertFalse(C.senal_vigente(s, 500.0))      # caducó: generador muerto

    def test_rutas_peligrosas(self):
        for rel in ("/etc", "lotes/../../etc"):
            with self.assertRaises(ValueError):
                C.senal("x", rel, 0, 1)
            self.assertFalse(C.senal_vigente(
                {"session_id": "x", "carpeta": rel, "expira_ts": 9e9}, 0))

    def test_basura(self):
        for d in (None, [], {}, {"session_id": "x"}, {"session_id": "x", "carpeta": "a",
                                                      "expira_ts": "nan?"}):
            self.assertFalse(C.senal_vigente(d, 0))


class TestMuestreo(unittest.TestCase):
    def test_ok(self):
        ls = [muestra(100 + 2 * i, port=p, rx=i, tx=i) for i in range(5) for p in (3, 4)]
        r = C.revisar_muestreo(ls, BORDES)
        self.assertTrue(r["ok"])
        self.assertEqual(r["puertos"]["s21-eth3"]["muestras"], 5)
        self.assertEqual(r["puertos"]["s21-eth3"]["dt_medio"], 2.0)

    def test_hueco_y_puerto_sin_muestras(self):
        ls = [muestra(t) for t in (100, 102, 105.1, 107)]
        r = C.revisar_muestreo(ls, BORDES)
        self.assertFalse(r["ok"])
        self.assertEqual(r["puertos"]["s21-eth3"]["fuera_de_rango"], 1)
        self.assertEqual(r["puertos"]["s21-eth3"]["peores"], [3.1])
        self.assertFalse(r["puertos"]["s21-eth4"]["ok"])

    def test_contador_que_baja(self):
        ls = [muestra(100, rx=10), muestra(102, rx=9)] + \
             [muestra(100 + 2 * i, port=4) for i in range(2)]
        r = C.revisar_muestreo(ls, BORDES)
        self.assertEqual(r["puertos"]["s21-eth3"]["retrocesos"], 2)   # pkts y bytes
        self.assertFalse(r["ok"])

    def test_ignora_puertos_ajenos_y_fuera_de_rango_temporal(self):
        ls = [muestra(90), muestra(100), muestra(102), muestra(100, port=1)] + \
             [muestra(100 + 2 * i, port=4) for i in range(2)]
        r = C.revisar_muestreo(ls, BORDES, desde=99)
        self.assertTrue(r["ok"])


class TestTcpdump(unittest.TestCase):
    def test_resumen(self):
        txt = ("tcpdump: listening on s21-eth3, link-type EN10MB (Ethernet), snapshot "
               "length 96 bytes\n1234 packets captured\n1300 packets received by filter\n"
               "66 packets dropped by kernel\n")
        self.assertEqual(C.resumen_tcpdump(txt), {"capturados": 1234, "recibidos_filtro": 1300,
                                                  "descartados_kernel": 66, "escuchando": True})

    def test_murio_sin_cerrar(self):
        r = C.resumen_tcpdump("tcpdump: listening on s21-eth3\n")
        self.assertIsNone(r["capturados"])


class Almacen:
    def __init__(self):
        self.json = {}

    def escribir_json(self, nombre, d):
        self.json[nombre] = d


class Parte:
    def __init__(self, nombre, falla=False, ok=True, log=None):
        self.nombre, self.falla, self.ok, self.log = nombre, falla, ok, log

    def iniciar(self):
        self.log.append("ini " + self.nombre)
        if self.falla:
            raise RuntimeError("no arrancó " + self.nombre)

    def detener(self):
        self.log.append("fin " + self.nombre)
        return {self.nombre: {"ok": self.ok}}


class TestGrabadorCompuesto(unittest.TestCase):
    def test_orden_y_captura_json(self):
        log, alm = [], Almacen()
        g = GrabadorCompuesto([Parte("pcap", log=log), Parte("stats", log=log)], alm, "s1")
        g.iniciar()
        g.detener()
        g.detener()                                        # idempotente
        self.assertEqual(log, ["ini pcap", "ini stats", "fin stats", "fin pcap"])
        self.assertEqual(alm.json["captura.json"]["estado"], "ok")

    def test_falla_al_arrancar_para_lo_arrancado(self):
        log, alm = [], Almacen()
        g = GrabadorCompuesto([Parte("pcap", log=log), Parte("stats", falla=True, log=log)],
                              alm, "s1")
        with self.assertRaises(RuntimeError):
            g.iniciar()
        self.assertEqual(log, ["ini pcap", "ini stats", "fin pcap"])
        c = alm.json["captura.json"]
        self.assertEqual(c["estado"], "con_problemas")
        self.assertIn("no arrancó stats", c["errores"][0])

    def test_parte_mala_marca_problema(self):
        alm = Almacen()
        g = GrabadorCompuesto([Parte("pcap", ok=False, log=[])], alm, "s1")
        g.iniciar()
        g.detener()
        self.assertEqual(alm.json["captura.json"]["estado"], "con_problemas")


class Reloj:
    def __init__(self, colector=None):
        self.t = 1000.0
        self.colector = colector       # se llama en cada dormir (simula al colector Ryu)

    def ahora(self):
        return self.t

    def dormir(self, s):
        self.t += s
        if self.colector:
            self.colector(self.t)


class TestSenalArchivo(unittest.TestCase):
    def setUp(self):
        self.raiz = tempfile.mkdtemp()
        self.carpeta = os.path.join(self.raiz, "lotes", "p", "sesiones", "s1")

    def tearDown(self):
        shutil.rmtree(self.raiz)

    def _colector(self, puertos):
        """Escribe muestras de `puertos` mientras la señal exista."""
        def tick(t):
            if not os.path.exists(os.path.join(self.raiz, C.ARCHIVO_SENAL)):
                return
            os.makedirs(self.carpeta, exist_ok=True)
            with open(os.path.join(self.carpeta, C.ARCHIVO_STATS), "a") as f:
                for p in puertos:
                    f.write(json.dumps(muestra(t, port=p)) + "\n")
        return tick

    def _senal(self, reloj, **kw):
        return SenalColectorArchivo(self.raiz, self.carpeta, "s1", BORDES, 300,
                                    reloj=reloj.ahora, dormir=reloj.dormir, **kw)

    def test_espera_muestras_y_borra_la_senal(self):
        reloj = Reloj()
        reloj.colector = self._colector((3, 4))
        s = self._senal(reloj)
        s.iniciar()
        with open(os.path.join(self.raiz, C.ARCHIVO_SENAL)) as f:
            d = json.load(f)
        self.assertEqual(d["carpeta"], "lotes/p/sesiones/s1")     # relativa a datos
        self.assertEqual(d["expira_ts"], 1000.0 + 300 + 120)
        s.detener()
        self.assertFalse(os.path.exists(os.path.join(self.raiz, C.ARCHIVO_SENAL)))

    def test_detener_espera_una_muestra_posterior(self):
        reloj = Reloj()
        reloj.colector = self._colector((3, 4))
        s = self._senal(reloj)
        s.iniciar()
        corte = reloj.t
        s.detener()
        with open(os.path.join(self.carpeta, C.ARCHIVO_STATS)) as f:
            ultimas = [json.loads(l)["ts"] for l in f]
        self.assertGreaterEqual(max(ultimas), corte)

    def test_sin_colector_falla_y_no_deja_senal(self):
        reloj = Reloj()
        reloj.colector = self._colector((3,))               # falta s21-eth4
        with self.assertRaises(RuntimeError) as cm:
            self._senal(reloj, espera_primera_s=1).iniciar()
        self.assertIn("s21-eth4", str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(self.raiz, C.ARCHIVO_SENAL)))

    def test_no_borra_la_senal_de_otra_sesion(self):
        reloj = Reloj()
        reloj.colector = self._colector((3, 4))
        s = self._senal(reloj)
        s.iniciar()
        ruta = os.path.join(self.raiz, C.ARCHIVO_SENAL)
        with open(ruta, "w") as f:
            json.dump(C.senal("otra", "x", 0, 9e9), f)
        s.detener()
        self.assertTrue(os.path.exists(ruta))


class TestSenalDefensa(unittest.TestCase):
    def test_lleva_modo_y_protegidos(self):
        from pgucc.nucleo import captura as C
        s = C.senal("s1", "lotes/x/sesiones/s1", 10.0, 500.0, defensa={"modo": "observar",
                                                                       "protegidos": ["h5", "h11"]})
        self.assertEqual(s["defensa"], {"modo": "observar", "protegidos": ["h11", "h5"]})
        self.assertTrue(C.senal_vigente(s, 20.0))
        self.assertNotIn("defensa", C.senal("s1", "x", 10.0, 500.0))
        with self.assertRaises(ValueError):
            C.senal("s1", "x", 10.0, 500.0, defensa={"modo": "atacar"})


if __name__ == "__main__":
    unittest.main()
