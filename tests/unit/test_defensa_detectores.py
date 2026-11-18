"""Detectores en vivo = cálculo por lotes de la Parte 2 (numpy/sklearn): trainer."""

import unittest

try:
    import numpy as np
    import pandas as pd
    from pgucc.defensa import detectores as D
    from pgucc.lstm import numpy_red, secuencias
    from pgucc.modelado import catalogo
except ImportError:
    D = None

from pgucc.nucleo import features


def vista(semilla=0):
    """3 puertos, ventanas cada 2 s con algunos huecos (como deja la fusión)."""
    rng = np.random.RandomState(semilla)
    regs = []
    for puerto in ("h1", "h2", "h3"):
        for i in range(40):
            if rng.rand() < 0.1:
                continue                     # ventana ausente
            r = {f: float(rng.gamma(2.0, 30.0)) for f in features.FEATURES}
            r.update(session_id="s1", host=puerto, t_rel=2.0 * i, label=int(rng.rand() < 0.2))
            regs.append(r)
    return pd.DataFrame(regs)


def en_vivo(det, df):
    """Alimenta al detector como el controlador: por tiempo, todos los puertos juntos."""
    out = np.full(len(df), np.nan)
    for t, g in df.groupby("t_rel", sort=True):
        filas = [(h, t, {f: r[f] for f in features.FEATURES}) for h, (_, r) in zip(g["host"], g.iterrows())]
        out[g.index.to_numpy()] = det.puntuar(filas)
    return out


@unittest.skipIf(D is None, "sin numpy/sklearn/pandas (corre en el trainer)")
class TestDetectores(unittest.TestCase):
    def test_tabla_igual_que_por_lotes(self):
        df = vista()
        X = df[features.FEATURES].to_numpy()
        m = catalogo.entrenar("RF", X, df["label"].to_numpy(), 1)
        meta = {"features": list(features.FEATURES)}
        det = D.DetectorTabla("RF", m, meta, 0.5)
        np.testing.assert_allclose(en_vivo(det, df), catalogo.puntaje(m, X))

    def test_secuencia_igual_que_por_lotes(self):
        df = vista(1)
        rng = np.random.RandomState(2)
        H, n = 4, 5
        m = numpy_red.LSTMNumpy({"w_ih": rng.randn(4 * H, 8), "w_hh": rng.randn(4 * H, H),
                                 "b_ih": rng.randn(4 * H), "b_hh": rng.randn(4 * H),
                                 "w_out": rng.randn(1, H), "b_out": rng.randn(1),
                                 "media": rng.rand(7), "desv": rng.rand(7) + 0.5})
        det = D.DetectorSecuencia("LSTM", m, {"ventanas": n}, 0.5)
        esperado = m.puntaje(secuencias.construir(df, n))
        # construir() guarda las secuencias en float32; en vivo se usan float64.
        np.testing.assert_allclose(en_vivo(det, df), esperado, atol=1e-6)

    def test_un_hilo(self):
        df = vista()
        m = catalogo.entrenar("KNN", df[features.FEATURES].to_numpy(), df["label"].to_numpy(), 1)
        self.assertEqual(m.get_params()["kneighborsclassifier__n_jobs"], -1)
        D.un_hilo(m)
        self.assertEqual(m.get_params()["kneighborsclassifier__n_jobs"], 1)

    def test_historial_acotado(self):
        df = vista(3)
        det = D.DetectorSecuencia("LSTM", numpy_red.LSTMNumpy({
            "w_ih": np.zeros((4, 8)), "w_hh": np.zeros((4, 1)), "b_ih": np.zeros(4), "b_hh": np.zeros(4),
            "w_out": np.zeros((1, 1)), "b_out": np.zeros(1), "media": np.zeros(7), "desv": np.ones(7)}),
            {"ventanas": 3}, 0.5)
        en_vivo(det, df)
        self.assertTrue(all(len(h) <= 6 for h in det._hist.values()))


if __name__ == "__main__":
    unittest.main()
