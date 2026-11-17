import unittest

from pgucc.nucleo import seleccion as S


def c(peor, fp=0, ms=1.0):
    return {"peor": peor, "fp_victima": fp, "ms": ms}


class TestElegir(unittest.TestCase):
    def test_peor_pliegue_manda(self):
        r = S.elegir({"RF": c(0.84), "DT": c(0.86), "BASE": c(0.43)})
        self.assertEqual(r["ganador"], "DT")
        self.assertEqual(r["orden"], ["DT", "RF", "BASE"])

    def test_empate_por_victima(self):
        r = S.elegir({"A": c(0.95, fp=50), "B": c(0.94, fp=3), "C": c(0.90, fp=0)})
        self.assertEqual(r["ganador"], "B")                 # C queda fuera del empate
        self.assertEqual(r["empatados"], ["A", "B"])
        self.assertIn("víctima", r["motivo"])

    def test_empate_por_liviandad(self):
        r = S.elegir({"RF": c(1.0, 0, 7.3), "LR": c(1.0, 0, 0.11), "SVC": c(0.999, 0, 0.65)})
        self.assertEqual(r["ganador"], "LR")
        self.assertIn("liviano", r["motivo"])

    def test_tolerancia_estricta(self):
        r = S.elegir({"A": c(0.90, fp=10), "B": c(0.88, fp=0)})   # 0,02 justo: no empata
        self.assertEqual(r["ganador"], "A")

    def test_peor_ignora_pliegues_sin_positivos(self):
        self.assertEqual(S.peor([0.9, None, 0.7]), 0.7)
        with self.assertRaises(ValueError):
            S.peor([None])


class TestMejorCombinacion(unittest.TestCase):
    def test_peor_pliegue_y_luego_media(self):
        # 0: media alta pero un pliegue malo; 1 y 2 empatan en peor pliegue; 2 tiene mejor media.
        self.assertEqual(S.mejor_combinacion([[1.0, 1.0, 0.5], [0.80, 0.81, 0.82], [0.81, 0.9, 0.95]]), 2)

    def test_empate_total_elige_la_primera(self):
        self.assertEqual(S.mejor_combinacion([[0.9, 0.9], [0.9, 0.9]]), 0)


class TestElegirD4(unittest.TestCase):
    def c(self, at, leg):
        return {"ataques_bloqueados": at, "bloqueos_legitimos": leg}

    def test_domina_el_de_menos_legitimos(self):
        r = S.elegir_d4({"LSTM": self.c(10, 3), "KNN": self.c(10, 0)}, "KNN")
        self.assertEqual(r["ganador"], "KNN")
        r = S.elegir_d4({"LSTM": self.c(10, 0), "KNN": self.c(10, 2)}, "KNN")
        self.assertEqual(r["ganador"], "LSTM")

    def test_no_puede_bloquear_menos_ataques(self):
        r = S.elegir_d4({"LSTM": self.c(10, 1), "KNN": self.c(8, 0)}, "KNN")
        self.assertEqual((r["ganador"], r["motivo"]), ("KNN", "ninguno domina: gana el conservador"))

    def test_empate_gana_el_conservador(self):
        self.assertEqual(S.elegir_d4({"LSTM": self.c(5, 0), "KNN": self.c(5, 0)}, "KNN")["ganador"], "KNN")

    def test_errores(self):
        with self.assertRaises(ValueError):
            S.elegir_d4({"LSTM": self.c(1, 0)}, "KNN")


if __name__ == "__main__":
    unittest.main()
