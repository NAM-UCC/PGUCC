"""Robustez (bootstrap por sesión + Wilcoxon): corre en el trainer."""

import unittest

try:
    import numpy as np
    import pandas as pd
    from scipy.stats import wilcoxon as wilcoxon_scipy
    from pgucc.modelado import robustez
except ImportError:
    robustez = None

from pgucc.nucleo import estadistica


@unittest.skipIf(robustez is None, "sin scipy/sklearn (corre en el contenedor trainer)")
class TestRobustez(unittest.TestCase):
    def test_wilcoxon_igual_a_scipy_sin_empates(self):
        rng = np.random.RandomState(1)
        for _ in range(40):
            n = rng.randint(5, 15)
            a, b = rng.rand(n), rng.rand(n)
            nuestro = estadistica.wilcoxon(list(a), list(b))
            ref = wilcoxon_scipy(a, b, mode="exact")
            self.assertAlmostEqual(nuestro["p"], ref.pvalue, places=10)
            self.assertAlmostEqual(nuestro["w"], ref.statistic)

    def oof(self, separa_a, separa_b, n_ses=12, filas=80, semilla=0):
        rng = np.random.RandomState(semilla)
        regs = []
        for s in range(n_ses):
            for i in range(filas):
                lab = int(s % 2 == 0 and 30 <= i < 45)
                regs.append({"session_id": "s{:02d}".format(s), "label": lab,
                             "A": rng.rand() + separa_a * lab, "B": rng.rand() + separa_b * lab})
        return pd.DataFrame(regs)

    def test_modelos_distintos_se_distinguen(self):
        r = robustez.robustez(self.oof(2.0, 0.2), ["A", "B"], "A", n=300, semilla=1)
        d = r["modelos"]["B"]["dif_ganador"]
        self.assertGreater(d["bajo"], 0)
        self.assertEqual(d["prob_gana_ganador"], 1.0)
        self.assertLess(r["modelos"]["B"]["wilcoxon_ganador"]["p"], 0.05)
        self.assertEqual(r["sesiones_con_positivos"], 6)
        ic = r["modelos"]["A"]["ic95"]
        self.assertLessEqual(ic["bajo"], r["modelos"]["A"]["pr_auc"] + 1e-9)

    def test_modelos_iguales_no_se_distinguen(self):
        r = robustez.robustez(self.oof(0.5, 0.5), ["A", "B"], "A", n=300, semilla=1)
        d = r["modelos"]["B"]["dif_ganador"]
        self.assertLess(d["bajo"], 0)
        self.assertGreater(d["alto"], 0)
        self.assertIn("≈", robustez.texto(r, ["A", "B"]))


if __name__ == "__main__":
    unittest.main()
