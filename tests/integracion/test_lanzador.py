"""Integración (contenedor mininet, con el controlador arriba):
    docker compose exec mininet python3 -m unittest tests.integracion.test_lanzador -v
Comprueba lo que las pruebas puras no pueden: que matar() no deja procesos
huérfanos generando tráfico y que el pid es el líder de su grupo."""

import os
import subprocess
import time
import unittest

try:
    from mininet.log import setLogLevel
    from pgucc import composicion
    from pgucc.adaptadores.lanzador_mininet import LanzadorMininet
except ImportError:              # fuera del contenedor
    composicion = None


def _grupo(pgid):
    out = subprocess.run(["ps", "-eo", "pid,pgid,cmd"], capture_output=True, text=True).stdout
    return [l for l in out.splitlines()[1:] if l.split()[1] == str(pgid)]


@unittest.skipIf(composicion is None, "solo dentro del contenedor mininet")
class TestLanzador(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setLogLevel("warning")
        cls.red = composicion.red()
        cls.red.iniciar()
        cls.lanz = LanzadorMininet(cls.red)

    @classmethod
    def tearDownClass(cls):
        cls.lanz.limpiar(["h1", "h2"])
        cls.red.detener()

    def test_matar_no_deja_huerfanos(self):
        cmd = ('bash -c "while true; do curl -s -o /dev/null --max-time 2 '
               'http://10.1.1.2:80/; sleep 1.5; done"')
        p = self.lanz.lanzar("h1", cmd, 60)
        time.sleep(1.0)
        self.assertIsNone(p.poll())
        self.assertEqual(os.getpgid(p.pid), p.pid)          # líder de grupo
        self.assertGreaterEqual(len(_grupo(p.pid)), 2)      # timeout + bash (+ curl/sleep)
        t = time.time()
        p.matar()
        self.assertLess(time.time() - t, 1.5)
        time.sleep(0.3)
        self.assertEqual(_grupo(p.pid), [])

    def test_hping3_se_detiene(self):
        p = self.lanz.lanzar("h1", "hping3 -S -p 80 -i u1000 10.1.1.2", 60)
        time.sleep(0.5)
        self.assertIsNone(p.poll())
        p.matar()
        time.sleep(0.2)
        self.assertEqual(_grupo(p.pid), [])

    def test_timeout_de_seguridad(self):
        p = self.lanz.lanzar("h1", "sleep 30", 1)
        time.sleep(3.5)
        self.assertIsNotNone(p.poll())


if __name__ == "__main__":
    unittest.main()
