"""Integración de 1.5 (contenedor mininet, con controller + colector arriba):
    docker compose exec mininet python3 -m unittest tests.integracion.test_validacion -v

Dos sesiones cortas (45 s, plan prueba-001 recortado, con un syn_flood_spoofed
desde los ~19 s) grabadas de verdad:
- normal    -> validación `ok` y pps_real coherente con la tasa nominal;
- saboteada -> el comando del ataque se cambia por `sleep`: la etiqueta dice
  ataque pero no sale nada -> validación `rechazada` (sin_trafico).
Tarda ~2 min. PGUCC_CONSERVAR=1 deja las carpetas para mirarlas.
"""

import os
import shutil
import time
import unittest

try:
    from mininet.log import setLogLevel
    from pgucc import composicion
    from pgucc.casos import maestro, sesion, validar
    from pgucc.nucleo import plan as P
except ImportError:              # fuera del contenedor
    composicion = None

LOTE = "integracion"
RECORTE_S = 45


def correr(p, etiqueta):
    sid = "{}-{}-{}".format(p.plan_id, etiqueta, time.strftime("%H%M%S"))
    topo = composicion.topologia()
    piezas = composicion.piezas_sesion(LOTE, sid, usar_captura=True, topo=topo,
                                       duracion_s=p.duracion_s)
    r = sesion.ejecutar_sesion(p, topo, meta={"session_id": sid, "origen": "integracion"},
                               **piezas)
    alm = composicion.almacen_sesion(r.carpeta)
    try:
        m = maestro.construir_maestro(alm)
        v = validar.validar_sesion(alm, composicion.lector_pcap())
    finally:
        alm.cerrar()
    return r, m, v


@unittest.skipIf(composicion is None, "solo dentro del contenedor mininet")
class TestValidacionEnVivo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setLogLevel("warning")
        exp = composicion.experimento()
        base = P.recortar(P.plan_lote(exp, composicion.topologia(), "prueba")[1], RECORTE_S)
        cls.ataques = base.ataques()
        assert cls.ataques, "el plan recortado debe tener al menos un ataque"
        sabotaje = tuple(e._replace(cmd="sleep 600") if e.kind == P.ATAQUE else e
                         for e in base.eventos)
        cls.normal = correr(base, "normal")
        cls.saboteada = correr(base._replace(eventos=sabotaje), "sabotaje")

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("PGUCC_CONSERVAR") != "1":
            shutil.rmtree(os.path.join(composicion.DATOS, "lotes", LOTE), ignore_errors=True)

    def test_normal_ok(self):
        r, m, v = self.normal
        self.assertEqual(r.estado, sesion.COMPLETA)
        self.assertEqual(v["estado"], "ok", v["motivos"])
        self.assertEqual(m["puertos"], 12)
        self.assertGreater(m["con_ataque"], 0)
        self.assertEqual(m["muestreo_malo"], 0)

    def test_pps_real_coherente(self):
        _, _, v = self.normal
        medidos = [e for e in v["eventos"] if e["medido"]]
        self.assertTrue(medidos)
        for e in medidos:
            # hping3 nunca supera la nominal (un poco de holgura por el reloj)
            self.assertLessEqual(e["pps_real"], 1.05 * e["rate_pps"], e)
            self.assertGreaterEqual(e["pps_real"], 0.3 * e["rate_pps"], e)
            self.assertEqual(e["cobertura"], 1.0, e)

    def test_saboteada_rechazada(self):
        r, m, v = self.saboteada
        self.assertEqual(r.estado, sesion.COMPLETA)      # la sesión en sí corrió bien
        self.assertGreater(m["con_ataque"], 0)            # y las etiquetas dicen ataque
        self.assertEqual(v["estado"], "rechazada")
        self.assertTrue(any("sin_trafico" in x for x in v["motivos"]), v["motivos"])


if __name__ == "__main__":
    unittest.main()
