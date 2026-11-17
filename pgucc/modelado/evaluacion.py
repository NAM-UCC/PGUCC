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

En 2.2 los modelos van con parámetros por defecto (modo rápido); el ajuste
anidado de hiperparámetros llega en 2.3.
"""

import time

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from pgucc.modelado import catalogo, datos
from pgucc.nucleo import pliegues as P
from pgucc.nucleo import umbral as U

COLUMNAS_OOF = ["session_id", "host", "t_rel", "label", "label_victim", "role", "attack_type"]


def evaluar(df, siglas, protocolo, log=print, columnas=None):
    """Devuelve (resultados, oof). `resultados` = {sigla: métricas}; `oof` = un
    DataFrame con las columnas de COLUMNAS_OOF, `pliegue` y un puntaje por modelo.
    `columnas`: qué ve el modelo (por defecto las 7 features)."""
    X, y, grupos = datos.X_y_grupos(df, columnas)
    conteos = datos.conteos_por_sesion(df)
    pls = P.pliegues(conteos, protocolo.k_externo, protocolo.semilla)
    pliegue_de = {s: i for i, g in enumerate(pls) for s in g}
    n_pliegue = np.array([pliegue_de[s] for s in grupos])

    oof = df[COLUMNAS_OOF].copy()
    oof["pliegue"] = n_pliegue + 1
    resultados = {}
    for sigla in siglas:
        nombre, balance = catalogo.info(sigla, protocolo.semilla)
        puntajes = np.full(len(y), np.nan)
        t_fit = t_pred = 0.0
        extra = []
        for i in range(len(pls)):
            val = n_pliegue == i
            t0 = time.time()
            m = catalogo.entrenar(sigla, X[~val], y[~val], protocolo.semilla, columnas)
            t1 = time.time()
            puntajes[val] = catalogo.puntaje(m, X[val])
            t2 = time.time()
            t_fit += t1 - t0
            t_pred += t2 - t1
            if hasattr(m, "descripcion"):
                extra.append(m.descripcion())
        oof[sigla] = puntajes
        r = metricas(puntajes, y, n_pliegue, df["label_victim"].to_numpy(), protocolo.tope_fpr)
        r.update(nombre=nombre, balance=balance, t_entrenar_s=round(t_fit, 2),
                 t_predecir_ms_por_1000=round(1000 * t_pred / len(y) * 1000, 3))
        if extra:
            r["detalle_por_pliegue"] = extra
        resultados[sigla] = r
        log("   {:4} PR-AUC {:.3f}  recall@FPR≤{:g}% {:.3f}  F1 {:.3f}  ({:.1f} s)".format(
            sigla, r["pr_auc"], 100 * protocolo.tope_fpr, r["en_umbral"]["recall"],
            r["en_umbral"]["f1"], t_fit))
    return resultados, oof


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
        filas.append({"modelo": sigla, "PR-AUC": r["pr_auc"],
                      "PR-AUC pliegues (mín–máx)": "{:.2f}–{:.2f}".format(min(pp), max(pp)),
                      "ROC-AUC": r["roc_auc"], "recall": e["recall"], "precisión": e["precision"],
                      "F1": e["f1"], "FPR": e["fpr"], "FP víctima": r["fp_victima"],
                      "entrenar s": r["t_entrenar_s"], "pred ms/1000": r["t_predecir_ms_por_1000"],
                      "balance": r["balance"]})
    return pd.DataFrame(filas).set_index("modelo").sort_values("PR-AUC", ascending=False)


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
