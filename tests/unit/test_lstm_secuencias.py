"""Armado de secuencias (numpy + pandas): corre en trainer y en lstm."""

import unittest

try:
    import numpy as np
    import pandas as pd
    from pgucc.lstm import secuencias
except ImportError:
    secuencias = None

from pgucc.nucleo import features


def vista(t_rels, host="h1", sid="s1"):
    regs = []
    for t in t_rels:
        r = {f: float(t) + j / 10 for j, f in enumerate(features.FEATURES)}
        r.update(session_id=sid, host=host, t_rel=float(t))
        regs.append(r)
    return pd.DataFrame(regs)


@unittest.skipIf(secuencias is None, "sin pandas")
class TestSecuencias(unittest.TestCase):
    def test_secuencia_completa_y_alineada(self):
        df = vista([0, 2, 4, 6])
        S = secuencias.construir(df, 3)
        self.assertEqual(S.shape, (4, 3, len(features.FEATURES) + 1))
        np.testing.assert_allclose(S[3, :, 0], [2, 4, 6])        # rx_pps = t_rel
        np.testing.assert_allclose(S[3, :, -1], [1, 1, 1])
        np.testing.assert_allclose(S[0, :, -1], [0, 0, 1])        # no hay pasado

    def test_hueco_queda_en_cero_con_presente_0(self):
        S = secuencias.construir(vista([0, 2, 6]), 3)              # falta t = 4
        np.testing.assert_allclose(S[2, :, -1], [1, 0, 1])          # mira 2, 4, 6
        np.testing.assert_allclose(S[2, 1, :-1], 0)

    def test_no_mezcla_hosts_ni_sesiones_y_respeta_el_orden(self):
        df = pd.concat([vista([4, 0, 2], host="h1"), vista([0, 2], host="h2"),
                        vista([2], sid="s2")], ignore_index=True)
        S = secuencias.construir(df, 2)
        np.testing.assert_allclose(S[0, :, 0], [2, 4])             # fila t=4 de h1
        np.testing.assert_allclose(S[1, :, -1], [0, 1])            # t=0 de h1
        np.testing.assert_allclose(S[5, :, -1], [0, 1])            # s2 no ve a s1

    def test_escalador(self):
        S = secuencias.construir(vista([0, 2, 4, 6, 8]), 3)
        e = secuencias.Escalador().ajustar(S)
        Z = e.transformar(S)
        presentes = Z[..., :-1][S[..., -1] == 1]
        self.assertLess(abs(presentes.mean()), 1e-5)
        self.assertTrue((Z[S[..., -1] == 0][:, :-1] == 0).all())


if __name__ == "__main__":
    unittest.main()
