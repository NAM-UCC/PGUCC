"""Modelo final: guardar, cargar, verificar y evaluar (sklearn): corre en el trainer."""

import os
import shutil
import tempfile
import unittest

try:
    import numpy as np
    from pgucc.modelado import artefactos, final
    from tests.unit.test_modelado_evaluacion import PROTO, separable, sintetico
except ImportError:
    artefactos = None


@unittest.skipIf(artefactos is None, "sin sklearn (corre en el contenedor trainer)")
class TestFinal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.csv = os.path.join(self.dir, "vista.csv")
        with open(self.csv, "w") as f:
            f.write("x\n")
        self.df = sintetico(separable)
        self.df["label_victim"] = 0
        self.df["rx_pps"] = 100.0

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_guardar_cargar_y_verificar(self):
        destino = os.path.join(self.dir, "D1")
        modelo, meta = artefactos.finalizar(self.df, "D1", "DT", {"max_depth": 4}, PROTO, self.csv,
                                            destino)
        self.assertTrue(os.path.exists(os.path.join(destino, "modelo.joblib")))
        self.assertEqual(meta["params"], {"max_depth": 4})
        self.assertEqual(meta["entrenado_con"]["sesiones"], 9)
        self.assertEqual(len(meta["control"]["puntaje"]), artefactos.N_CONTROL)
        ok, dif, _ = artefactos.verificar(destino)
        self.assertTrue(ok)
        self.assertEqual(dif, 0.0)

    def test_verificar_detecta_un_modelo_cambiado(self):
        destino = os.path.join(self.dir, "D1")
        artefactos.finalizar(self.df, "D1", "LR", {}, PROTO, self.csv, destino)
        artefactos.finalizar(self.df, "D1", "GNB", {}, PROTO, self.csv, os.path.join(self.dir, "otro"))
        shutil.copy(os.path.join(self.dir, "otro", "modelo.joblib"), os.path.join(destino, "modelo.joblib"))
        ok, dif, _ = artefactos.verificar(destino)
        self.assertFalse(ok)

    def test_umbral_con_params_respeta_el_tope(self):
        t, m = artefactos.umbral_con_params(self.df, "LR", {}, PROTO)
        self.assertLessEqual(m["fpr"], PROTO.tope_fpr)
        self.assertEqual(m["recall"], 1.0)

    def test_evaluar_final(self):
        mod, meta = artefactos.finalizar(self.df, "D1", "LR", {}, PROTO, self.csv,
                                         os.path.join(self.dir, "m"))
        base, meta_b = artefactos.finalizar(self.df, "D1", "BASE", {}, PROTO, self.csv,
                                            os.path.join(self.dir, "b"))
        prueba = sintetico(separable, semilla=9)
        prueba["label_victim"] = 0
        prueba["rx_pps"] = 100.0
        r = final.evaluar_final(prueba, mod, meta, base, meta_b, n_boot=200, semilla=1)
        self.assertAlmostEqual(r["resultado"]["pr_auc"], 1.0)
        self.assertEqual(r["resultado"]["eventos"]["frac_detectados"], 1.0)
        self.assertEqual(r["sesiones_con_ataque"], 3)
        self.assertIn("ic95", r["linea_base"])


if __name__ == "__main__":
    unittest.main()
