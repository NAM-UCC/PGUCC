import unittest

from pgucc.nucleo import defensa_resumen as R


def ataque(vista, det=True, bloq=True, td=1.0, tb=3.0, vb=None):
    return {"vista": vista, "detectado": det, "bloqueado": bloq, "t_deteccion_s": td if det else None,
            "t_bloqueo_s": tb if bloq else None, "vista_bloqueo": (vb or vista) if bloq else None}


def sesion(ataques, falsos=(), mit=None):
    return {"evaluacion": {"ataques": list(ataques), "falsos_bloqueos": list(falsos), "protegidos": []},
            "mitigacion": mit, "dur_s": 300.0}


class TestResumen(unittest.TestCase):
    def test_metricas(self):
        ses = [sesion([ataque("D1"), ataque("D1", bloq=False)]),
               sesion([ataque("D2", tb=5.0, vb="D3")], falsos=[{"rol": "legítimo", "duracion_s": 30}],
                      mit=[{"enviados_antes": 100, "llegados_antes": 100, "enviados_despues": 900,
                            "llegados_despues": 0}])]
        m = R.metricas(ses)
        self.assertEqual(m["por_vista"]["D1"]["frac_bloqueados"], 0.5)
        self.assertEqual(m["por_vista"]["total"]["bloqueados"], 2)
        self.assertEqual(m["por_vista"]["D2"]["bloqueo_de_otra_vista"], 1)
        self.assertAlmostEqual(m["mitigacion"]["frac_llega_total"], 0.1)
        self.assertEqual(m["mitigacion"]["frac_llega_tras_bloqueo"], 0.0)
        self.assertEqual(m["falsos_bloqueos"]["sobre_legitimos"], 1)
        self.assertAlmostEqual(m["falsos_bloqueos"]["horas_puerto"], 2.0)   # 2 × 300 s × 12 puertos

    def test_intervalos(self):
        ses = [sesion([ataque("D1", tb=t)]) for t in (2.0, 3.0, 4.0, 5.0)]
        r = R.con_intervalos(ses, n=200, semilla=1)
        ic = r["ic95"]["D1"]["t_bloqueo_mediana_s"]
        self.assertLessEqual(ic["bajo"], r["por_vista"]["D1"]["t_bloqueo_mediana_s"])
        self.assertGreaterEqual(ic["alto"], r["por_vista"]["D1"]["t_bloqueo_mediana_s"])
        self.assertEqual(r["ic95"]["D1"]["frac_bloqueados"]["bajo"], 1.0)


if __name__ == "__main__":
    unittest.main()
