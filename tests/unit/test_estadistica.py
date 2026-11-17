import unittest

from pgucc.nucleo import estadistica as E


class TestBootstrap(unittest.TestCase):
    def test_remuestreos(self):
        r = E.remuestreos(["c", "a", "b"], 50, 1)
        self.assertEqual(len(r), 50)
        self.assertTrue(all(len(x) == 3 and set(x) <= {"a", "b", "c"} for x in r))
        self.assertEqual(r, E.remuestreos(["a", "b", "c"], 50, 1))      # determinista
        self.assertNotEqual(r, E.remuestreos(["a", "b", "c"], 50, 2))
        self.assertTrue(any(len(set(x)) < 3 for x in r))                # con reemplazo

    def test_percentil_como_numpy(self):
        self.assertEqual(E.percentil([1, 2, 3, 4], 50), 2.5)
        self.assertEqual(E.percentil([5, 1, 3], 0), 1)
        self.assertEqual(E.percentil([5, 1, 3], 100), 5)
        self.assertAlmostEqual(E.percentil(list(range(11)), 2.5), 0.25)

    def test_intervalo(self):
        i = E.intervalo(list(range(1001)))
        self.assertAlmostEqual(i["bajo"], 25.0)
        self.assertAlmostEqual(i["alto"], 975.0)


class TestWilcoxon(unittest.TestCase):
    def test_todos_a_favor(self):
        # n = 6, todos positivos: p = 2 / 64.
        r = E.wilcoxon([2, 3, 4, 5, 6, 7], [1, 1, 1, 1, 1, 1])
        self.assertEqual((r["n"], r["gana"], r["pierde"], r["w"]), (6, 6, 0, 0.0))
        self.assertAlmostEqual(r["p"], 2 / 64)

    def test_simetrico_y_ceros(self):
        r = E.wilcoxon([1, 2, 3, 3], [2, 1, 3, 3])
        self.assertEqual((r["n"], r["empata"]), (2, 2))
        self.assertEqual(r["p"], 1.0)
        self.assertEqual(E.wilcoxon([1, 1], [1, 1])["p"], 1.0)

    def test_valor_conocido(self):
        # d = 1..5 con un negativo en el rango 1: W- = 1, W+ = 14.
        # P(W+ >= 14) = P(W+ <= 1) = 2/32 → bilateral 4/32.
        r = E.wilcoxon([1 - 0.1, 2, 3, 4, 5], [1, 0, 0, 0, 0])
        self.assertEqual(r["w"], 1.0)
        self.assertAlmostEqual(r["p"], 4 / 32)

    def test_errores(self):
        with self.assertRaises(ValueError):
            E.wilcoxon([1, 2], [1])


if __name__ == "__main__":
    unittest.main()
