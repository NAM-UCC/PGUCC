"""Validación de la LSTM con los MISMOS pliegues externos por sesión y las
mismas métricas (modelado.evaluacion.metricas) que los modelos de sklearn."""

import time

import numpy as np

from pgucc.lstm import red as R
from pgucc.lstm import secuencias
from pgucc.modelado import datos, evaluacion


def evaluar(df, protocolo, n=8, config=R.CONFIG, log=print):
    S = secuencias.construir(df, n)
    _, y, grupos = datos.X_y_grupos(df)
    parts = evaluacion.particiones_indices(grupos, datos.conteos_por_sesion(df), protocolo)
    p = np.full(len(y), np.nan)
    n_pliegue = np.empty(len(y), dtype=int)
    t0 = time.time()
    for i, (ie, iv, _) in enumerate(parts):
        esc = secuencias.Escalador().ajustar(S[ie])
        red = R.entrenar(esc.transformar(S[ie]), y[ie], protocolo.semilla + i, config)
        p[iv] = R.puntaje(red, esc.transformar(S[iv]))
        n_pliegue[iv] = i
        log("   pliegue {}: {:.0f} s".format(i + 1, time.time() - t0))
    t_fit = time.time() - t0
    r = evaluacion.metricas(p, y, n_pliegue, df["label_victim"].to_numpy(), protocolo.tope_fpr)
    r.update(nombre="LSTM ({} ventanas)".format(n), balance="pos_weight", ventanas=n, config=config,
             t_entrenar_s=round(t_fit, 1))
    return r, p
