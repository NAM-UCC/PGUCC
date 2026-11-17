"""
Pruebas de autenticidad: ¿el modelo detecta el TRÁFICO o hace trampa?

1. Solo metadatos (`solo_metadatos`). Se entrena con lo que NO es tráfico:
   número de host, dpid, puerto y tiempo dentro de la sesión (t_rel). Si así
   se detectan ataques mejor que con la línea base, hay una pista escondida
   (por ejemplo "el atacante suele ser h3" o "los ataques caen a mitad de
   sesión") y los resultados con las features no valen. Debe quedar cerca de
   la proporción de positivos.

2. Etiquetas desplazadas (`etiquetas_desplazadas`). En cada (sesión, host) se
   corre la serie de etiquetas en el tiempo un desplazamiento al azar (circular,
   entre 1/4 y 3/4 de la sesión) y se repite la validación completa. Cada
   sesión y cada host conservan cuántas ventanas de ataque tienen, pero ya no
   caen donde hubo ataque de verdad. Si el modelo "acierta" igual, el
   resultado no viene del tráfico. p-valor = (1 + n.º de corridas con PR-AUC >=
   la real) / (n + 1).
"""

import numpy as np

from pgucc.modelado import evaluacion

METADATOS = ["n_host", "dpid", "port", "t_rel"]


def con_metadatos(df):
    out = df.copy()
    out["n_host"] = out["host"].str.lstrip("h").astype(int)
    return out


def solo_metadatos(df, siglas, protocolo, log=print):
    """{sigla: métricas} entrenando solo con METADATOS."""
    res, _ = evaluacion.evaluar(con_metadatos(df), siglas, protocolo, log=log,
                                columnas=METADATOS)
    return res


def desplazar(df, semilla):
    """Copia de df con `label` desplazada circularmente dentro de cada
    (session_id, host), ordenando por t_rel."""
    rng = np.random.RandomState(semilla)
    out = df.reset_index(drop=True).copy()
    nuevo = out["label"].to_numpy().copy()
    orden = out.sort_values(["session_id", "host", "t_rel"]).index.to_numpy()
    claves = out.loc[orden, ["session_id", "host"]].to_numpy()
    inicio = 0
    for fin in list(np.flatnonzero((claves[1:] != claves[:-1]).any(axis=1)) + 1) + [len(orden)]:
        filas = orden[inicio:fin]
        n = len(filas)
        if n > 3:
            k = rng.randint(n // 4, 3 * n // 4 + 1)
            nuevo[filas] = np.roll(out["label"].to_numpy()[filas], k)
        inicio = fin
    out["label"] = nuevo
    return out


def etiquetas_desplazadas(df, sigla, protocolo, n=30, log=print):
    """PR-AUC real, las n PR-AUC con etiquetas desplazadas y el p-valor."""
    real = evaluacion.evaluar(df, [sigla], protocolo, log=lambda m: None)[0][sigla]["pr_auc"]
    nulas = []
    for i in range(n):
        d = desplazar(df, protocolo.semilla * 100 + i)
        nulas.append(evaluacion.evaluar(d, [sigla], protocolo, log=lambda m: None)[0][sigla]["pr_auc"])
    p = (1 + sum(x >= real for x in nulas)) / (n + 1)
    log("   {:4} PR-AUC real {:.3f} | desplazadas: media {:.3f}, máx {:.3f} (n={}) | p = {:.3f}".format(
        sigla, real, float(np.mean(nulas)), max(nulas), n, p))
    return {"modelo": sigla, "pr_auc_real": real, "pr_auc_desplazadas": nulas,
            "media_desplazadas": float(np.mean(nulas)), "max_desplazadas": max(nulas),
            "n": n, "p_valor": p}
