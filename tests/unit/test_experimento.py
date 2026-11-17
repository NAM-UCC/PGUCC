import os
import unittest

from pgucc.nucleo import experimento as X
from tests.unit.comun import experimento_dict


class TestExperimento(unittest.TestCase):
    def test_valido(self):
        e = X.desde_dict(experimento_dict(), "abc")
        self.assertEqual(e.sha256, "abc")
        self.assertEqual(e.ataques_por_sesion, (2, 3))
        self.assertEqual(e.lotes["prueba"].semilla, 202)
        self.assertEqual(e.legitimo.fc_clientes, (3, 5))

    def assertError(self, d, texto):
        with self.assertRaises(X.ErrorExperimento) as cm:
            X.desde_dict(d)
        self.assertIn(texto, str(cm.exception))

    def test_ataque_desconocido(self):
        self.assertError(experimento_dict(tipos_ataque=["syn_flood", "nuke"]), "desconocidos")

    def test_rango_invertido(self):
        self.assertError(experimento_dict(tasa_pps=[3000, 200]), "min")

    def test_ataques_no_caben(self):
        self.assertError(experimento_dict(ataques_por_sesion=[2, 5], ataque_dur_s=[60, 75]),
                         "no caben")

    def test_semillas_repetidas(self):
        d = experimento_dict()
        d["lotes"]["prueba"]["semilla"] = 101
        self.assertError(d, "propia semilla")

    def test_rol_de_lote(self):
        d = experimento_dict()
        d["lotes"]["prueba"]["rol"] = "validacion"
        self.assertError(d, "rol")

    def test_falta_clave(self):
        d = experimento_dict()
        del d["legitimo"]
        self.assertError(d, "falta")

    def test_flash_crowd_no_es_tipo_de_fondo(self):
        d = experimento_dict()
        d["legitimo"]["tipos"] = ["http", "flash_crowd"]
        self.assertError(d, "flash_crowd")
