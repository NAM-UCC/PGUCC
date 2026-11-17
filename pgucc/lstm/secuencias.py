"""
Ventanas → secuencias (solo numpy).

Para cada fila de la vista (ventana t de un puerto) se arma la secuencia de las
N ventanas que terminan en t, del MISMO host y la MISMA sesión: t−2(N−1) s, …,
t−2 s, t. La etiqueta es la de la última ventana, así que cada fila de la vista
recibe exactamente un puntaje, igual que los demás modelos.

La fusión quitó ventanas (transiciones y huecos de muestreo). Si una ventana
anterior no está, esa posición va en ceros y una 8.ª columna `presente` lo
dice, para que la red distinga "no hay dato" de "no hubo tráfico".

Escalado: log1p y estandarización con media y desviación calculadas SOLO con
las filas de entrenamiento del pliegue (como en el pipeline de sklearn).
"""

import numpy as np

from pgucc.nucleo import features

VENTANA_S = 2.0


def construir(df, n):
    """Arreglo (filas, n, 8) alineado con el orden de `df`: 7 features crudas
    + presente. La última posición es la ventana de la fila."""
    F = df[list(features.FEATURES)].to_numpy(dtype=float)
    out = np.zeros((len(df), n, len(features.FEATURES) + 1), dtype=np.float32)
    claves = df["session_id"].astype(str) + "|" + df["host"].astype(str)
    t = df["t_rel"].to_numpy(dtype=float)
    for _, idx in df.groupby(claves.to_numpy()).indices.items():
        idx = idx[np.argsort(t[idx], kind="stable")]
        tg = t[idx]
        for o in range(n):                       # o = cuántas ventanas hacia atrás
            buscado = tg - VENTANA_S * o
            j = np.searchsorted(tg, buscado)
            j = np.clip(j, 0, len(tg) - 1)
            ok = np.abs(tg[j] - buscado) < 0.5
            pos = n - 1 - o
            out[idx[ok], pos, :-1] = F[idx[j[ok]]]
            out[idx[ok], pos, -1] = 1.0
    return out


class Escalador:
    """log1p + estandarización de las 7 features, ajustada con las posiciones
    presentes de las filas de entrenamiento. Las ausentes quedan en 0."""

    def ajustar(self, S):
        v = np.log1p(S[..., :-1][S[..., -1] == 1])
        self.media = v.mean(axis=0)
        self.desv = v.std(axis=0) + 1e-6
        return self

    def transformar(self, S):
        out = S.copy()
        presente = S[..., -1:] == 1
        z = (np.log1p(S[..., :-1]) - self.media) / self.desv
        out[..., :-1] = np.where(presente, z, 0.0)
        return out.astype(np.float32)
