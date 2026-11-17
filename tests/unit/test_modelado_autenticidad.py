"""Pruebas anti-fuga con fugas plantadas (sklearn): corre en el trainer."""

import unittest

try:
    import numpy as np
    from pgucc.modelado import autenticidad
    from tests.unit.test_modelado_evaluacion import PROTO, separable, sintetico
except ImportError:
    autenticidad = None


@unittest.skipIf(autenticidad is None, "sin sklearn (corre en el contenedor trainer)")
class TestAutenticidad(unittest.TestCase):
    def test_metadatos_detectan_fuga_plantada(self):
        # Fuga plantada: el atacante siempre es h7 y el tráfico no dice nada.
        df = sintetico(lambda rng, label, s: rng.gamma(2.0, 10.0, 7))
        df.loc[df["label"] == 1, "host"] = "h7"
        df["dpid"], df["port"] = 21, 1
        res = autenticidad.solo_metadatos(df, ["DT"], PROTO, log=lambda m: None)
        self.assertGreater(res["DT"]["pr_auc"], 0.9)

    def test_metadatos_sin_fuga(self):
        df = sintetico(separable)
        df["host"] = ["h{}".format(1 + i % 12) for i in range(len(df))]
        df["dpid"], df["port"] = 21, 1
        res = autenticidad.solo_metadatos(df, ["RF"], PROTO, log=lambda m: None)
        self.assertLess(res["RF"]["pr_auc"], 0.5)

    def test_desplazar_conserva_conteos_y_mueve_etiquetas(self):
        df = sintetico(separable)
        d = autenticidad.desplazar(df, 3)
        self.assertEqual(d.groupby(["session_id", "host"])["label"].sum().to_dict(),
                         df.groupby(["session_id", "host"])["label"].sum().to_dict())
        self.assertLess(((d["label"] == 1) & (df["label"] == 1)).sum(), df["label"].sum() / 2)

    def test_desplazadas_p_valor(self):
        r = autenticidad.etiquetas_desplazadas(sintetico(separable), "LR", PROTO, n=9,
                                               log=lambda m: None)
        self.assertAlmostEqual(r["p_valor"], 0.1)          # real gana a las 9: 1/10
        self.assertLess(r["max_desplazadas"], 0.5)


if __name__ == "__main__":
    unittest.main()
