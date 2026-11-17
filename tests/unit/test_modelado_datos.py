"""Carga de vistas (pandas): corre en el contenedor trainer; en el host se salta."""

import csv
import os
import shutil
import tempfile
import unittest

try:
    import pandas  # noqa: F401
    from pgucc.modelado import datos
except ImportError:
    datos = None

from pgucc.nucleo import features, fusion, pliegues


def fila(sid, i, label, lote="entrenamiento", victima=0, tipo=""):
    f = {c: "" for c in fusion.COLUMNAS_VISTA}
    f.update(lote=lote, session_id=sid, host="h{}".format(i % 12 + 1), dpid=21, port=1,
             win_inicio=1000 + 2 * i, win_fin=1002 + 2 * i, t_rel=2 * i, label=label,
             label_ataque=label, label_victim=victima, role="attacker" if label else "legit",
             attack_type=tipo if label else "", traffic_type="", transition=0)
    for j, n in enumerate(features.FEATURES):
        f[n] = 10.0 * (j + 1) + i + 500 * label
    return f


@unittest.skipIf(datos is None, "sin pandas (corre en el contenedor trainer)")
class TestCargarVista(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        filas = []
        for s in range(6):
            sid = "entrenamiento-{:03d}-20261117-000000".format(s)
            for i in range(20):
                filas.append(fila(sid, i, 1 if (s < 3 and 5 <= i < 5 + s + 2) else 0,
                                  tipo="syn_flood_spoofed"))
        filas.append(fila("prueba-000-20261117-000000", 0, 1, lote="prueba", tipo="syn_flood_spoofed"))
        with open(os.path.join(self.dir, "D3_spoofing.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fusion.COLUMNAS_VISTA)
            w.writeheader()
            w.writerows(filas)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_carga_y_filtra_lote(self):
        df = datos.cargar_vista(self.dir, "D3", "entrenamiento")
        self.assertEqual(len(df), 120)
        self.assertEqual(set(df["lote"]), {"entrenamiento"})
        self.assertEqual(len(datos.cargar_vista(self.dir, "D3")), 121)

    def test_X_y_grupos(self):
        df = datos.cargar_vista(self.dir, "D3", "entrenamiento")
        X, y, g = datos.X_y_grupos(df)
        self.assertEqual(X.shape, (120, len(features.FEATURES)))
        self.assertEqual(int(y.sum()), 2 + 3 + 4)
        self.assertEqual(len(set(g)), 6)
        self.assertEqual(float(X[0, 0]), 10.0)    # primera feature = rx_pps

    def test_conteos_alimentan_los_pliegues(self):
        c = datos.conteos_por_sesion(datos.cargar_vista(self.dir, "D3", "entrenamiento"))
        self.assertEqual(sorted(p for _, p in c.values()), [0, 0, 0, 2, 3, 4])
        g = pliegues.pliegues(c, 3, 1)
        self.assertTrue(all(any(c[s][1] for s in x) for x in g))

    def test_resumen(self):
        r = datos.resumen_vista(datos.cargar_vista(self.dir, "D3", "entrenamiento"))
        self.assertEqual(list(r["positivos"])[:3], [4, 3, 2])
        self.assertEqual(r["tipos"].iloc[0], "syn_flood_spoofed")

    def test_errores(self):
        with self.assertRaises(datos.ErrorDatos):
            datos.cargar_vista(self.dir, "D9")
        with self.assertRaises(datos.ErrorDatos):
            datos.cargar_vista(self.dir, "D1")            # no existe el archivo
        with self.assertRaises(datos.ErrorDatos):
            datos.cargar_vista(self.dir, "D3", "otro")    # lote sin filas


if __name__ == "__main__":
    unittest.main()
