"""La LSTM en numpy da lo mismo que PyTorch (solo corre en el contenedor lstm)."""

import os
import tempfile
import unittest

try:
    import numpy as np
    import torch  # noqa: F401
    from pgucc.lstm import numpy_red, red, secuencias
except ImportError:
    numpy_red = None


@unittest.skipIf(numpy_red is None, "sin PyTorch (corre en el contenedor lstm)")
class TestLSTMNumpy(unittest.TestCase):
    def test_igual_a_pytorch(self):
        rng = np.random.RandomState(0)
        S = np.zeros((300, 6, 8), dtype=np.float32)
        S[..., :-1] = rng.gamma(2.0, 50.0, (300, 6, 7))
        S[..., -1] = (rng.rand(300, 6) > 0.1).astype(np.float32)
        y = (S[:, -1, 0] > 100).astype(int)
        esc = secuencias.Escalador().ajustar(S)
        r = red.entrenar(esc.transformar(S), y, 1, dict(red.CONFIG, epocas=2))
        esperado = red.puntaje(r, esc.transformar(S))
        m = numpy_red.desde_torch(r, esc)
        np.testing.assert_allclose(m.puntaje(S), esperado, atol=1e-5)
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "pesos.npz")
            m.guardar(ruta)
            np.testing.assert_allclose(numpy_red.LSTMNumpy.desde_archivo(ruta).puntaje(S), esperado,
                                       atol=1e-5)


if __name__ == "__main__":
    unittest.main()
