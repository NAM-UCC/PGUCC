import unittest

from pgucc.nucleo import eventos as E


def serie(etiquetas, alarmas, sid="s1", host="h2", t0=0.0, tipo="syn_flood"):
    """Ventanas de 2 s; etiquetas/alarmas como cadenas '0'/'1' y '.'/'x'."""
    return [{"session_id": sid, "host": host, "t_rel": t0 + 2 * i, "label": int(e),
             "alarma": a == "x", "attack_type": tipo if e == "1" else "", "rx_pps": 1000.0}
            for i, (e, a) in enumerate(zip(etiquetas, alarmas))]


class TestEventos(unittest.TestCase):
    def test_un_evento_detectado_con_latencia(self):
        evs = E.eventos(serie("0011110", "...xx.."))
        self.assertEqual(len(evs), 1)
        e = evs[0]
        self.assertTrue(e["detectado"])
        self.assertEqual((e["inicio_s"], e["latencia_s"], e["ventanas"], e["dur_s"]), (4.0, 2.0, 4, 8.0))
        self.assertEqual(e["frac_ventanas"], 0.5)

    def test_no_detectado(self):
        e = E.eventos(serie("0111", "x..."))[0]       # la alarma cae en una ventana normal
        self.assertFalse(e["detectado"])
        self.assertIsNone(e["latencia_s"])

    def test_dos_eventos_por_hueco(self):
        # ventanas de ataque en t = 0, 2 y luego 12, 14: hueco de 10 s → dos eventos
        filas = serie("11", "x.") + serie("11", "..", t0=12.0)
        evs = E.eventos(filas)
        self.assertEqual(len(evs), 2)
        self.assertEqual([e["detectado"] for e in evs], [True, False])

    def test_una_ventana_perdida_no_parte_el_evento(self):
        filas = serie("11", "..") + serie("11", ".x", t0=6.0)   # hueco de 4 s
        evs = E.eventos(filas)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["latencia_s"], 8.0)

    def test_hosts_y_sesiones_separados(self):
        filas = serie("11", "x.", host="h2") + serie("11", "..", host="h3") + serie("1", "x", sid="s2")
        self.assertEqual(len(E.eventos(filas)), 3)

    def test_falsas_alarmas_y_episodios(self):
        # 8 normales: alarmas en 2 rachas (xx y x) → 3 ventanas, 2 episodios
        fa = E.falsas_alarmas(serie("00000000", ".xx...x."))
        self.assertEqual((fa["ventanas_normales"], fa["ventanas_fp"], fa["episodios_fp"]), (8, 3, 2))
        self.assertAlmostEqual(fa["horas_puerto"], 16 / 3600)
        self.assertAlmostEqual(fa["episodios_fp_por_hora"], 2 / (16 / 3600))

    def test_resumen(self):
        evs = (E.eventos(serie("11", "x.", host="h1")) + E.eventos(serie("111", "..x", host="h2"))
               + E.eventos(serie("11", "..", host="h3")))
        r = E.resumen(evs)
        self.assertEqual((r["eventos"], r["detectados"]), (3, 2))
        self.assertAlmostEqual(r["frac_detectados"], 2 / 3)
        self.assertEqual((r["latencia_mediana_s"], r["latencia_max_s"]), (2.0, 4.0))   # [0, 4]
        self.assertIsNone(E.resumen([])["frac_detectados"])


if __name__ == "__main__":
    unittest.main()
