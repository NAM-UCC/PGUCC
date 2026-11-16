"""Máquina de estados de etiquetas (portada de proyecto-grado, mismos casos)."""

import unittest

from pgucc.nucleo import etiquetas as E

ROLES = {"h1": "attacker", "h2": "victim", "h3": "attacker", "h4": "legit"}


def ataque(pid, src, dst, atype="syn_flood", rate=1000, evento="e0"):
    return E.Proceso(pid, "attack", (src,), (dst,), evento, attack_type=atype, rate_pps=rate, pid=111)


def legit(pid, src, dst, tipo="http", evento="e9"):
    return E.Proceso(pid, "normal", (src,), (dst,), evento, traffic_type=tipo, pid=222)


class TestEtiquetas(unittest.TestCase):
    def setUp(self):
        self.lineas = []
        self.etq = E.Etiquetador(ROLES, self.lineas.append)

    def de(self, host, motivos=None):
        return [l for l in self.lineas if l["host"] == host
                and (motivos is None or l["motivo"] in motivos)]

    def test_campos(self):
        self.etq.inicio_sesion(100.0)
        self.assertEqual(tuple(self.lineas[0]), E.CAMPOS)

    def test_proceso_normal(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h2"))
        self.etq.proceso_fin(140.0, "e0:h1")
        self.etq.fin_sesion(180.0)
        h1 = self.de("h1")
        self.assertEqual([l["motivo"] for l in h1], [E.INICIO_SESION, E.INICIO_PROGRAMADO,
                                                     E.FIN_PROGRAMADO, E.FIN_SESION])
        self.assertEqual((h1[1]["label_ataque"], h1[1]["role"], h1[1]["attack_type"],
                          h1[1]["rate_pps"]), (1, "attacker", "syn_flood", 1000))
        self.assertEqual(h1[2]["label_ataque"], 0)
        durante = self.de("h2", [E.INICIO_PROGRAMADO])
        self.assertEqual(len(durante), 1)
        self.assertEqual((durante[0]["label_victim"], durante[0]["role"]), (1, "victim"))
        self.assertIsNone(durante[0]["attack_type"])     # la víctima no lleva attack_type

    def test_proceso_muere_antes(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h2"))
        self.etq.proceso_murio(125.0, "e0:h1")
        muerte = self.de("h1", [E.PROCESO_MURIO])
        self.assertEqual(len(muerte), 1)
        self.assertEqual((muerte[0]["ts"], muerte[0]["label_ataque"], muerte[0]["role"]),
                         (125.0, 0, "attacker"))

    def test_fallo_arranque(self):
        self.etq.inicio_sesion(100.0)
        self.etq.fallo_arranque(112.0, ataque("e0:h1", "h1", "h2"))
        self.etq.fin_sesion(180.0)
        fallo = self.de("h1", [E.FALLO_ARRANQUE])
        self.assertEqual(len(fallo), 1)
        self.assertEqual(fallo[0]["label_ataque"], 0)
        self.assertTrue(all(l["label_victim"] == 0 for l in self.de("h2")))

    def test_varias_fuentes(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h2"))
        self.etq.proceso_inicio(111.0, ataque("e0:h3", "h3", "h2"))
        self.etq.proceso_fin(140.0, "e0:h1")
        self.etq.proceso_fin(141.0, "e0:h3")
        cambios = self.de("h2", [E.INICIO_PROGRAMADO, E.FIN_PROGRAMADO])
        self.assertEqual([l["label_victim"] for l in cambios], [1, 0])
        self.assertEqual(cambios[1]["ts"], 141.0)     # vuelve con la ÚLTIMA fuente

    def test_victima_atacada_dos_veces(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h2", evento="e0"))
        self.etq.proceso_inicio(120.0, ataque("e1:h3", "h3", "h2", "udp_flood", evento="e1"))
        self.etq.proceso_fin(135.0, "e0:h1")
        self.etq.proceso_fin(150.0, "e1:h3")
        cambios = self.de("h2", [E.INICIO_PROGRAMADO, E.FIN_PROGRAMADO])
        self.assertEqual([(l["ts"], l["label_victim"]) for l in cambios], [(110.0, 1), (150.0, 0)])

    def test_legit_y_victima_a_la_vez(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(105.0, legit("e9:h4", "h4", "h2"))
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h4"))
        bajo = [l for l in self.de("h4") if l["label_victim"] == 1]
        self.assertEqual((bajo[-1]["role"], bajo[-1]["traffic_type"]), ("victim", "http"))

    def test_flash_crowd_varios_clientes(self):
        self.etq.inicio_sesion(100.0)
        fc = E.Proceso("e5", "flash_crowd", ("h1", "h4"), ("h2",), "e5", traffic_type="flash_crowd")
        self.etq.proceso_inicio(110.0, fc)
        for h in ("h1", "h4"):
            l = self.de(h, [E.INICIO_PROGRAMADO])[0]
            self.assertEqual((l["role"], l["label_ataque"], l["traffic_type"]),
                             ("legit", 0, "flash_crowd"))
        self.assertEqual(self.de("h2", [E.INICIO_PROGRAMADO]), [])   # recibir no es ser víctima

    def test_solo_cambios(self):
        self.etq.inicio_sesion(100.0)
        self.etq.proceso_inicio(110.0, ataque("e0:h1", "h1", "h2"))
        self.etq.proceso_fin(140.0, "e0:h1")
        self.etq.fin_sesion(180.0)
        self.assertEqual([l["motivo"] for l in self.de("h3")], [E.INICIO_SESION, E.FIN_SESION])

    def test_fin_sesion_idempotente(self):
        self.etq.inicio_sesion(100.0)
        self.etq.fin_sesion(180.0)
        n = len(self.lineas)
        self.etq.fin_sesion(181.0)
        self.assertEqual(len(self.lineas), n)


if __name__ == "__main__":
    unittest.main()
