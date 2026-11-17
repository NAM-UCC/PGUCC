import random
import unittest

from pgucc.nucleo import umbral as U


class TestUmbral(unittest.TestCase):
    def test_respeta_el_tope(self):
        azar = random.Random(3)
        for _ in range(200):
            n = azar.randint(5, 400)
            y = [1 if azar.random() < 0.1 else 0 for _ in range(n)] + [0]
            p = [round(azar.random(), 2) for _ in y]       # con muchos empates
            tope = azar.choice([0.0, 0.01, 0.05, 0.2])
            t = U.umbral_por_fpr(p, y, tope)
            self.assertLessEqual(U.matriz(p, y, t)["fpr"], tope + 1e-12)

    def test_maximo_recall_y_el_mas_alto(self):
        # Fuerza bruta sobre todos los umbrales observados.
        azar = random.Random(5)
        for _ in range(300):
            y = [1 if azar.random() < 0.2 else 0 for _ in range(60)] + [0]
            p = [round(azar.random(), 2) for _ in y]
            tope = azar.choice([0.0, 0.05, 0.2])
            t = U.umbral_por_fpr(p, y, tope)
            validos = [(U.matriz(p, y, c)["recall"], c) for c in set(p) | {t}
                       if U.matriz(p, y, c)["fpr"] <= tope + 1e-12]
            mejor_recall = max(r for r, _ in validos)
            self.assertEqual(U.matriz(p, y, t)["recall"], mejor_recall)
            if mejor_recall > 0:
                self.assertEqual(t, max(c for r, c in validos if r == mejor_recall))

    def test_no_gasta_el_presupuesto_si_no_hace_falta(self):
        # Separación perfecta: el umbral queda en el ataque más bajo, con 0 FP.
        y = [0] * 100 + [1] * 5
        p = [i / 1000 for i in range(100)] + [0.9, 0.95, 0.97, 0.98, 0.99]
        t = U.umbral_por_fpr(p, y, 0.05)
        self.assertEqual(t, 0.9)
        m = U.matriz(p, y, t)
        self.assertEqual((m["recall"], m["fp"]), (1.0, 0))

    def test_casos_a_mano(self):
        y = [0] * 10 + [1, 1]
        p = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.85, 0.95]
        self.assertEqual(U.umbral_por_fpr(p, y, 0.1), 0.85)    # 1 FP (0.9) permitido
        self.assertEqual(U.umbral_por_fpr(p, y, 0.0), 0.95)    # 0 FP
        self.assertEqual(U.umbral_por_fpr(p, y, 0.25), 0.85)   # 2 FP permitidos, pero no hacen falta
        # Ningún positivo sobre el máximo negativo: no se detecta nada.
        t = U.umbral_por_fpr([0.5, 0.5, 0.2], [0, 0, 1], 0.0)
        self.assertGreater(t, 0.5)
        self.assertEqual(U.matriz([0.5, 0.5, 0.2], [0, 0, 1], t)["fp"], 0)

    def test_errores(self):
        for args in (([1.0], [1], 0.01), ([1.0, 0.0], [0, 1], 1.0), ([float("nan")], [0], 0.01)):
            with self.assertRaises(U.ErrorUmbral):
                U.umbral_por_fpr(*args)

    def test_matriz(self):
        m = U.matriz([0.9, 0.8, 0.3, 0.1], [1, 0, 1, 0], 0.5)
        self.assertEqual((m["vp"], m["fp"], m["vn"], m["fn"]), (1, 1, 1, 1))
        self.assertEqual((m["precision"], m["recall"], m["fpr"]), (0.5, 0.5, 0.5))

    def test_precision_promedio(self):
        self.assertEqual(U.precision_promedio([0.9, 0.8, 0.1], [1, 1, 0]), 1.0)
        # Orden: +, -, +  →  1/2·1 + 1/2·2/3
        self.assertAlmostEqual(U.precision_promedio([0.9, 0.5, 0.1], [1, 0, 1]), 0.5 + 1 / 3)
        # Todo empatado: la prevalencia.
        self.assertAlmostEqual(U.precision_promedio([0.5] * 4, [1, 0, 0, 0]), 0.25)
        with self.assertRaises(U.ErrorUmbral):
            U.precision_promedio([0.1], [0])


class TestMargen(unittest.TestCase):
    def test_punto_medio_del_hueco(self):
        # El caso de D3: normales hasta 0,54, ataques desde 0,888.
        y = [0] * 200 + [1] * 10
        p = [0.54 * i / 199 for i in range(200)] + [0.888 + 0.01 * i for i in range(10)]
        r = U.umbral_con_margen(p, y, 0.01)
        self.assertAlmostEqual(r["alto"], 0.888)
        self.assertAlmostEqual(r["bajo"], 0.54)             # el negativo más alto
        self.assertAlmostEqual(r["umbral"], 0.714)
        self.assertAlmostEqual(r["umbral"], (r["bajo"] + r["alto"]) / 2)
        # Misma matriz de confusión que el umbral pegado.
        self.assertEqual(U.matriz(p, y, r["umbral"]), U.matriz(p, y, r["alto"]))
        # Y un ataque más suave (0,83) que antes quedaba fuera ahora entra.
        self.assertGreater(0.83, r["umbral"])

    def test_misma_matriz_siempre(self):
        azar = random.Random(9)
        for _ in range(200):
            y = [1 if azar.random() < 0.1 else 0 for _ in range(80)] + [0, 1]
            p = [round(azar.random(), 3) for _ in y]
            r = U.umbral_con_margen(p, y, 0.05)
            self.assertEqual(U.matriz(p, y, r["umbral"]), U.matriz(p, y, r["alto"]))
            self.assertLessEqual(r["umbral"], r["alto"])


if __name__ == "__main__":
    unittest.main()
