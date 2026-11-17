import unittest

from pgucc.nucleo import pliegues as P


def conteos(n_pos=9, n_neg=19):
    """Parecido a D3/D4 de dataset-v1: 9 sesiones con positivos de 28."""
    c = {}
    for i in range(n_pos):
        c["s{:02d}".format(i)] = (1700 + i, 30 + 17 * i)
    for i in range(n_neg):
        c["s{:02d}".format(n_pos + i)] = (1650 + 3 * i, 0)
    return c


class TestPliegues(unittest.TestCase):
    def test_cada_sesion_en_un_solo_pliegue(self):
        c = conteos()
        g = P.pliegues(c, 5, 7)
        todas = [s for x in g for s in x]
        self.assertEqual(sorted(todas), sorted(c))
        self.assertEqual(len(todas), len(set(todas)))

    def test_cada_pliegue_tiene_positivos(self):
        c = conteos()
        for semilla in range(30):
            for r in P.resumen(c, P.pliegues(c, 5, semilla)):
                self.assertGreaterEqual(r["sesiones_positivas"], 1)

    def test_reparto_equilibrado(self):
        c = conteos()
        res = P.resumen(c, P.pliegues(c, 5, 3))
        sesiones = [r["sesiones"] for r in res]
        self.assertLessEqual(max(sesiones) - min(sesiones), 1)
        pos = [r["positivos"] for r in res]
        self.assertLess(max(pos) / min(pos), 2.5)

    def test_sesiones_positivas_parejas(self):
        # 9 sesiones con ataque en 5 pliegues: 2-2-2-2-1, nunca 1-1-1-3-3.
        c = conteos()
        for semilla in range(30):
            sp = [r["sesiones_positivas"] for r in P.resumen(c, P.pliegues(c, 5, semilla))]
            self.assertLessEqual(max(sp) - min(sp), 1, sp)

    def test_determinista_y_depende_de_la_semilla(self):
        c = conteos()
        self.assertEqual(P.pliegues(c, 5, 101), P.pliegues(c, 5, 101))
        self.assertNotEqual(P.pliegues(c, 5, 101), P.pliegues(c, 5, 102))

    def test_valor_fijo(self):
        # Igual en 3.8, 3.10 y 3.14: si cambia, cambian los resultados publicados.
        self.assertEqual(P.pliegues(conteos(6, 4), 3, 1), FIJO)

    def test_pocas_sesiones_positivas(self):
        with self.assertRaises(P.ErrorPliegues):
            P.pliegues(conteos(n_pos=4), 5, 1)
        with self.assertRaises(P.ErrorPliegues):
            P.pliegues(conteos(), 1, 1)

    def test_conteo_invalido(self):
        with self.assertRaises(P.ErrorPliegues):
            P.pliegues({"a": (5, 9), "b": (5, 1)}, 2, 1)

    def test_particiones(self):
        c = conteos()
        g = P.pliegues(c, 5, 1)
        for i, (ent, val) in enumerate(P.particiones(g)):
            self.assertEqual(val, g[i])
            self.assertFalse(set(ent) & set(val))
            self.assertEqual(sorted(ent + val), sorted(c))

    def test_anidados_no_ven_la_sesion_de_validacion(self):
        c = conteos()
        externos = P.anidados(c, 5, 3, 101)
        self.assertEqual(len(externos), 5)
        for ent, val, internos in externos:
            self.assertEqual(len(internos), 3)
            for ient, ival in internos:
                self.assertFalse(set(ient + ival) & set(val))
                self.assertEqual(sorted(ient + ival), sorted(ent))
                self.assertTrue(any(c[s][1] > 0 for s in ival))


FIJO = [['s00', 's05', 's06', 's09'], ['s01', 's04', 's08'], ['s02', 's03', 's07']]

if __name__ == "__main__":
    unittest.main()
