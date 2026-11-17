"""
La LSTM exportada, ejecutada SOLO con numpy (sin PyTorch). Es lo que cargará
el defensor en el controller (numpy 1.19, Python 3.8).

Ecuaciones de torch.nn.LSTM (orden de compuertas i, f, g, o):
    z = x_t·W_ihᵀ + b_ih + h·W_hhᵀ + b_hh
    i = σ(z_i)  f = σ(z_f)  g = tanh(z_g)  o = σ(z_o)
    c = f·c + i·g      h = o·tanh(c)
Salida: σ(h_último·W_outᵀ + b_out).

El escalado (log1p + estandarización con las medias del entrenamiento) va
dentro: `puntaje` recibe las secuencias CRUDAS de secuencias.construir.
"""

import numpy as np

CLAVES = ("w_ih", "w_hh", "b_ih", "b_hh", "w_out", "b_out", "media", "desv")


def _sigmoide(x):
    return 1.0 / (1.0 + np.exp(-x))


class LSTMNumpy:
    def __init__(self, pesos):
        faltan = [k for k in CLAVES if k not in pesos]
        if faltan:
            raise ValueError("faltan pesos: {}".format(faltan))
        self.p = {k: np.asarray(pesos[k], dtype=np.float64) for k in CLAVES}

    @classmethod
    def desde_archivo(cls, ruta):
        with np.load(ruta) as z:
            return cls({k: z[k] for k in CLAVES})

    def guardar(self, ruta):
        np.savez(ruta, **self.p)

    def escalar(self, S):
        S = np.asarray(S, dtype=np.float64)
        out = S.copy()
        presente = S[..., -1:] == 1
        z = (np.log1p(S[..., :-1]) - self.p["media"]) / self.p["desv"]
        out[..., :-1] = np.where(presente, z, 0.0)
        return out

    def puntaje(self, S):
        X = self.escalar(S)
        n, pasos, _ = X.shape
        H = self.p["w_hh"].shape[1]
        h = np.zeros((n, H))
        c = np.zeros((n, H))
        for t in range(pasos):
            z = X[:, t, :] @ self.p["w_ih"].T + self.p["b_ih"] + h @ self.p["w_hh"].T + self.p["b_hh"]
            i, f, g, o = (z[:, k * H:(k + 1) * H] for k in range(4))
            c = _sigmoide(f) * c + _sigmoide(i) * np.tanh(g)
            h = _sigmoide(o) * np.tanh(c)
        return _sigmoide(h @ self.p["w_out"].T + self.p["b_out"]).ravel()


def desde_torch(red, escalador):
    """Pesos de una pgucc.lstm.red.Red entrenada + su Escalador."""
    sd = {k: v.detach().cpu().numpy() for k, v in red.state_dict().items()}
    return LSTMNumpy({"w_ih": sd["lstm.weight_ih_l0"], "w_hh": sd["lstm.weight_hh_l0"],
                      "b_ih": sd["lstm.bias_ih_l0"], "b_hh": sd["lstm.bias_hh_l0"],
                      "w_out": sd["salida.weight"], "b_out": sd["salida.bias"],
                      "media": escalador.media, "desv": escalador.desv})
