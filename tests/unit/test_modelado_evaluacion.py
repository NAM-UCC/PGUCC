"""Catálogo y evaluación con datos sintéticos (sklearn): corre en el trainer."""

import unittest

try:
    import numpy as np
    import pandas as pd
    from pgucc.modelado import catalogo, evaluacion
except ImportError:
    catalogo = None

from pgucc.nucleo import features, protocolo

PROTO = protocolo.desde_dict({
    "dataset": "x", "lote_entrenamiento": "entrenamiento", "lote_prueba": "prueba",
    "semilla": 7, "k_externo": 3, "k_interno": 2, "tope_fpr": 0.01,
    "vistas": ["D1"]})


def sintetico(senal, n_ses=9, filas=150, semilla=0):
    """DataFrame con la forma de una vista. `senal(rng, label, sesion)` da la
    fila de 7 features."""
    rng = np.random.RandomState(semilla)
    regs = []
    for s in range(n_ses):
        for i in range(filas):
            label = int(s % 3 == 0 and 40 <= i < 60)      # 3 sesiones con ataque
            f = senal(rng, label, s)
            reg = dict(zip(features.FEATURES, f))
            reg.update(session_id="entrenamiento-{:03d}-x".format(s), host="h1", t_rel=2.0 * i,
                       label=label, label_victim=0, role="attacker" if label else "legit",
                       attack_type="syn_flood" if label else "")
            regs.append(reg)
    return pd.DataFrame(regs)


def separable(rng, label, s):
    return rng.gamma(2.0, 10.0, 7) + (500.0 if label else 0.0)


def ruido(rng, label, s):
    return rng.gamma(2.0, 10.0, 7)


@unittest.skipIf(catalogo is None, "sin sklearn (corre en el contenedor trainer)")
class TestEvaluacion(unittest.TestCase):
    def test_modelo_perfecto_y_al_azar(self):
        res, _ = evaluacion.evaluar(sintetico(separable), ["BASE", "LR"], PROTO, log=lambda m: None)
        self.assertAlmostEqual(res["LR"]["pr_auc"], 1.0, places=6)
        self.assertEqual(res["LR"]["en_umbral"]["recall"], 1.0)
        self.assertEqual(res["LR"]["en_umbral"]["fp"], 0)       # no gasta el presupuesto
        res, _ = evaluacion.evaluar(sintetico(ruido), ["LR", "GNB"], PROTO, log=lambda m: None)
        for r in res.values():
            self.assertLess(r["pr_auc"], 3 * r["prevalencia"])   # ≈ prevalencia (0,044)

    def test_no_puede_memorizar_sesiones(self):
        # La única "pista" identifica la sesión. Con pliegues por sesión el modelo
        # nunca vio la sesión que puntúa, así que no le sirve.
        def por_sesion(rng, label, s):
            return np.r_[float(s), rng.gamma(2.0, 10.0, 6)]

        df = sintetico(por_sesion)
        df["label"] = (df["session_id"].str[-5:-2].astype(int) % 3 == 0).astype(int)
        res, _ = evaluacion.evaluar(df, ["DT"], PROTO, log=lambda m: None)
        self.assertLess(res["DT"]["pr_auc"], 0.6)

    def test_oof_completo_y_por_pliegue(self):
        df = sintetico(separable)
        res, oof = evaluacion.evaluar(df, ["BASE"], PROTO, log=lambda m: None)
        self.assertEqual(len(oof), len(df))
        self.assertFalse(oof["BASE"].isna().any())
        self.assertEqual(oof.groupby("session_id")["pliegue"].nunique().max(), 1)
        self.assertEqual(len(res["BASE"]["pr_auc_por_pliegue"]), 3)

    def test_todos_los_modelos_entrenan_y_puntuan(self):
        df = sintetico(separable, n_ses=3, filas=80)
        X = df[features.FEATURES].to_numpy()
        y = df["label"].to_numpy()
        for sigla in catalogo.SIGLAS:
            m = catalogo.entrenar(sigla, X, y, 1)
            p = catalogo.puntaje(m, X)
            self.assertEqual(p.shape, (len(y),), sigla)
            self.assertGreater(p[y == 1].mean(), p[y == 0].mean(), sigla)

    def test_linea_base_elige_la_feature_informativa(self):
        def solo_tx(rng, label, s):
            f = rng.gamma(2.0, 10.0, 7)
            f[features.FEATURES.index("tx_pps")] -= 30.0 * label
            return f

        df = sintetico(solo_tx)
        m = catalogo.entrenar("BASE", df[features.FEATURES].to_numpy(), df["label"].to_numpy(), 1)
        self.assertEqual(m.descripcion(), "tx_pps bajo")

    def test_pesos_balanceados(self):
        w = catalogo.pesos_balanceados(np.array([0, 0, 0, 1]))
        self.assertAlmostEqual(w[:3].sum(), w[3:].sum())
        with self.assertRaises(ValueError):
            catalogo.pesos_balanceados(np.array([0, 0]))



@unittest.skipIf(catalogo is None, "sin sklearn (corre en el contenedor trainer)")
class TestPrecisionPromedio(unittest.TestCase):
    def test_igual_a_sklearn(self):
        from sklearn.metrics import average_precision_score
        from pgucc.nucleo import umbral
        rng = np.random.RandomState(4)
        for _ in range(50):
            y = (rng.rand(300) < 0.05).astype(int)
            y[0] = 1
            p = np.round(rng.rand(300) + 0.5 * y, 2)      # con empates
            self.assertAlmostEqual(umbral.precision_promedio(p, y),
                                   average_precision_score(y, p), places=12)


if __name__ == "__main__":
    unittest.main()
