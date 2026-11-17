"""
Evaluación por sesión (Parte 2).

`evaluar(df, siglas, protocolo)`: validación con los pliegues EXTERNOS de
nucleo.pliegues. En cada pliegue se entrena cada modelo con las sesiones de
entrenamiento y se puntúan las de validación. Así cada ventana recibe un
puntaje "fuera de pliegue" de un modelo que nunca vio su sesión, y de esos
puntajes salen todas las métricas:

- PR-AUC (precisión promedio) global fuera de pliegue y por pliegue;
- ROC-AUC (referencia);
- umbral de operación con FPR <= tope (nucleo.umbral) y, en ese umbral,
  precisión, recall, F1, FPR y falsas alarmas sobre ventanas de víctima;
- tiempos: entrenamiento total y predicción por cada 1000 ventanas.

Dos modos:
- rápido (2.2): cada modelo con sus parámetros por defecto;
- anidado (2.3): en cada pliegue externo, los hiperparámetros se eligen con
  pliegues INTERNOS hechos solo con las sesiones de entrenamiento de ese
  pliegue (nucleo.pliegues.anidados). La sesión con la que se evalúa nunca
  participa del ajuste. Criterio interno: nucleo.seleccion.mejor_combinacion
  (mejor peor pliegue; a igualdad, mejor media).

Además, en modo anidado se eligen los `params_finales` para el modelo que se
reentrenará con todas las sesiones: el mismo criterio, usando como pliegues
los externos.
"""

import time

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from pgucc.modelado import catalogo, datos
from pgucc.nucleo import pliegues as P
from pgucc.nucleo import seleccion
from pgucc.nucleo import umbral as U

COLUMNAS_OOF = ["session_id", "host", "t_rel", "label", "label_victim", "role", "attack_type"]


def particiones_indices(grupos, conteos, protocolo):
    """Por pliegue externo: (idx_entrenar, idx_validar, [(idx_ent_int, idx_val_int)]),
    como arreglos de posiciones. Los internos salen SOLO de idx_entrenar."""
    out = []
    for ent, val, internos in P.anidados(conteos, protocolo.k_externo, protocolo.k_interno,
                                          protocolo.semilla):
        out.append((np.flatnonzero(np.isin(grupos, ent)), np.flatnonzero(np.isin(grupos, val)),
                    [(np.flatnonzero(np.isin(grupos, ie)), np.flatnonzero(np.isin(grupos, iv)))
                     for ie, iv in internos]))
    return out


def ajustar(sigla, X, y, particiones, semilla, columnas=None):
    """Elige la combinación de la rejilla con `particiones` [(idx_ent, idx_val)].
    Devuelve (params, tabla) con la PR-AUC de cada combinación en cada partición."""
    combos = catalogo.combinaciones(sigla)
    if len(combos) == 1:
        return combos[0], []
    tabla = []
    for params in combos:
        aps = []
        for ie, iv in particiones:
            m = catalogo.entrenar(sigla, X[ie], y[ie], semilla, columnas, params)
            aps.append(float(average_precision_score(y[iv], catalogo.puntaje(m, X[iv]))))
        tabla.append(aps)
    i = seleccion.mejor_combinacion(tabla)
    return combos[i], [{"params": catalogo.texto_params(c), "pr_auc": t}
                       for c, t in zip(combos, tabla)]


def evaluar(df, siglas, protocolo, log=print, columnas=None, anidado=False):
    """Devuelve (resultados, oof). `resultados` = {sigla: métricas}; `oof` = un
    DataFrame con las columnas de COLUMNAS_OOF, `pliegue` y un puntaje por modelo.
    `columnas`: qué ve el modelo (por defecto las 7 features).
    `anidado`: ajustar hiperparámetros con pliegues internos (2.3)."""
    X, y, grupos = datos.X_y_grupos(df, columnas)
    conteos = datos.conteos_por_sesion(df)
    parts = particiones_indices(grupos, conteos, protocolo)
    n_pliegue = np.empty(len(y), dtype=int)
    for i, (_, iv, _) in enumerate(parts):
        n_pliegue[iv] = i

    oof = df[COLUMNAS_OOF].copy()
    oof["pliegue"] = n_pliegue + 1
    resultados = {}
    for sigla in siglas:
        nombre, balance = catalogo.info(sigla, protocolo.semilla)
        puntajes = np.full(len(y), np.nan)
        t_fit = t_pred = t_ajuste = 0.0
        extra, elegidos = [], []
        for ie, iv, internos in parts:
            params = {}
            if anidado:
                t0 = time.time()
                params, _ = ajustar(sigla, X, y, internos, protocolo.semilla, columnas)
                t_ajuste += time.time() - t0
                elegidos.append(catalogo.texto_params(params))
            t0 = time.time()
            m = catalogo.entrenar(sigla, X[ie], y[ie], protocolo.semilla, columnas, params)
            t1 = time.time()
            puntajes[iv] = catalogo.puntaje(m, X[iv])
            t2 = time.time()
            t_fit += t1 - t0
            t_pred += t2 - t1
            if hasattr(m, "descripcion"):
                extra.append(m.descripcion())
        oof[sigla] = puntajes
        r = metricas(puntajes, y, n_pliegue, df["label_victim"].to_numpy(), protocolo.tope_fpr)
        r.update(nombre=nombre, balance=balance, t_entrenar_s=round(t_fit, 2),
                 t_predecir_ms_por_1000=round(1000 * t_pred / len(y) * 1000, 3))
        if anidado:
            t0 = time.time()
            finales, tabla = ajustar(sigla, X, y, [(ie, iv) for ie, iv, _ in parts],
                                     protocolo.semilla, columnas)
            t_ajuste += time.time() - t0
            r.update(params_por_pliegue=elegidos, params_finales=finales,
                     params_finales_texto=catalogo.texto_params(finales),
                     rejilla_final=tabla, t_ajuste_s=round(t_ajuste, 1))
        if extra:
            r["detalle_por_pliegue"] = extra
        resultados[sigla] = r
        log("   {:4} PR-AUC {:.3f}  peor pliegue {:.3f}  recall@FPR≤{:g}% {:.3f}  "
            "FP víctima {:4}  ({:.1f} s)".format(
                sigla, r["pr_auc"], r["peor_pliegue"], 100 * protocolo.tope_fpr,
                r["en_umbral"]["recall"], r["fp_victima"], t_fit + t_ajuste))
    return resultados, oof


def elegir_ganador(resultados):
    """Aplica nucleo.seleccion.elegir a los resultados de una vista."""
    return seleccion.elegir({s: {"peor": r["peor_pliegue"], "fp_victima": r["fp_victima"],
                                 "ms": r["t_predecir_ms_por_1000"]}
                             for s, r in resultados.items()})


def metricas(puntajes, y, n_pliegue, victima, tope_fpr):
    """Métricas de un modelo a partir de sus puntajes fuera de pliegue."""
    puntajes = np.asarray(puntajes, dtype=float)
    por_pliegue = []
    for i in sorted(set(n_pliegue)):
        m = n_pliegue == i
        por_pliegue.append(float(average_precision_score(y[m], puntajes[m]))
                           if y[m].any() else None)
    t = U.umbral_por_fpr(puntajes, y, tope_fpr)
    en_umbral = U.matriz(puntajes, y, t)
    neg_vic = (y == 0) & (victima == 1)
    fp_victima = int((puntajes[neg_vic] >= t).sum())
    return {
        "pr_auc": float(average_precision_score(y, puntajes)),
        "pr_auc_por_pliegue": por_pliegue,
        "peor_pliegue": seleccion.peor(por_pliegue),
        "roc_auc": float(roc_auc_score(y, puntajes)),
        "prevalencia": float(y.mean()),
        "umbral": float(t),
        "en_umbral": en_umbral,
        "fp_victima": fp_victima,
        "fp_victima_frac": fp_victima / en_umbral["fp"] if en_umbral["fp"] else 0.0,
    }


def tabla(resultados):
    """DataFrame ordenado por PR-AUC, para imprimir o mostrar en el notebook."""
    filas = []
    for sigla, r in resultados.items():
        e = r["en_umbral"]
        pp = [x for x in r["pr_auc_por_pliegue"] if x is not None]
        filas.append({"modelo": sigla, "peor pliegue": min(pp), "PR-AUC": r["pr_auc"],
                      "mejor pliegue": max(pp),
                      "ROC-AUC": r["roc_auc"], "recall": e["recall"], "precisión": e["precision"],
                      "F1": e["f1"], "FPR": e["fpr"], "FP víctima": r["fp_victima"],
                      "entrenar s": r["t_entrenar_s"], "pred ms/1000": r["t_predecir_ms_por_1000"],
                      "balance": r["balance"]})
    return pd.DataFrame(filas).set_index("modelo").sort_values(
        ["peor pliegue", "FP víctima"], ascending=[False, True])


def guardar(carpeta, vista, modo, resultados, oof, protocolo, extra=None):
    """Escribe <carpeta>/<modo>/<vista>.json (métricas) y <vista>_oof.csv.gz
    (puntajes fuera de pliegue). Devuelve la ruta del JSON."""
    import json
    import os
    import platform

    import sklearn
    destino = os.path.join(carpeta, modo)
    os.makedirs(destino, exist_ok=True)
    doc = {
        "vista": vista, "modo": modo, "creado": time.strftime("%Y-%m-%d %H:%M:%S"),
        "dataset": protocolo.dataset, "lote": protocolo.lote_entrenamiento,
        "protocolo_sha256": protocolo.sha256, "semilla": protocolo.semilla,
        "k_externo": protocolo.k_externo, "tope_fpr": protocolo.tope_fpr,
        "versiones": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                      "numpy": np.__version__, "pandas": pd.__version__},
        "modelos": resultados,
    }
    doc.update(extra or {})
    ruta = os.path.join(destino, vista + ".json")
    with open(ruta + ".tmp", "w") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
    os.replace(ruta + ".tmp", ruta)
    oof.to_csv(os.path.join(destino, vista + "_oof.csv.gz"), index=False, compression="gzip")
    return ruta
