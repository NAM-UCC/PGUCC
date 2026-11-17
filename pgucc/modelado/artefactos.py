"""
Modelo final de cada vista (2.6): se entrena con TODAS las sesiones de
entrenamiento y se guarda listo para el defensor.

datos/modelos/<dataset>/final/<vista>/
  modelo.joblib   el estimador de scikit-learn (0.24, igual que el controller)
  modelo.json     todo lo necesario para usarlo y auditarlo:
                  vista, modelo, hiperparámetros, umbral, features EN ORDEN,
                  versiones, sha256 del CSV de la vista y del protocolo,
                  decisión declarada (si hubo), métricas de validación y una
                  MUESTRA de control (filas + puntaje esperado) para verificar
                  que el modelo predice igual en otro contenedor.

El umbral se recalcula con validación por sesión usando exactamente los
hiperparámetros finales (los del modo anidado variaban por pliegue).
"""

import hashlib
import json
import os
import platform
import time

import joblib
import numpy as np
import sklearn

from pgucc.modelado import catalogo
from pgucc.nucleo import features
from pgucc.nucleo import umbral as U

# pandas solo hace falta para ENTRENAR; cargar y verificar (en el controller,
# que no tiene pandas) no lo necesitan: por eso datos/evaluacion se importan
# dentro de las funciones.

N_CONTROL = 40


def sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def puntajes_fuera_de_pliegue(df, sigla, params, protocolo):
    """Puntajes fuera de pliegue (pliegues externos por sesión) con params FIJOS."""
    from pgucc.modelado import datos, evaluacion
    X, y, grupos = datos.X_y_grupos(df)
    parts = evaluacion.particiones_indices(grupos, datos.conteos_por_sesion(df), protocolo)
    p = np.full(len(y), np.nan)
    for ie, iv, _ in parts:
        m = catalogo.entrenar(sigla, X[ie], y[ie], protocolo.semilla, params=params)
        p[iv] = catalogo.puntaje(m, X[iv])
    return p, y


def umbral_con_params(df, sigla, params, protocolo):
    """Puntajes fuera de pliegue (pliegues externos) con params FIJOS y el
    umbral con FPR <= tope sobre ellos."""
    from pgucc.modelado import datos, evaluacion
    X, y, grupos = datos.X_y_grupos(df)
    parts = evaluacion.particiones_indices(grupos, datos.conteos_por_sesion(df), protocolo)
    p = np.full(len(y), np.nan)
    for ie, iv, _ in parts:
        m = catalogo.entrenar(sigla, X[ie], y[ie], protocolo.semilla, params=params)
        p[iv] = catalogo.puntaje(m, X[iv])
    t = U.umbral_por_fpr(p, y, protocolo.tope_fpr)
    return float(t), U.matriz(p, y, t)


def muestra_control(df, n=N_CONTROL, semilla=0):
    """Filas fijas para verificar predicciones: mitad positivas, mitad negativas."""
    rng = np.random.RandomState(semilla)
    pos = np.flatnonzero(df["label"].to_numpy() == 1)
    neg = np.flatnonzero(df["label"].to_numpy() == 0)
    idx = np.r_[rng.choice(pos, min(n // 2, len(pos)), replace=False),
                rng.choice(neg, min(n - n // 2, len(neg)), replace=False)]
    return df.iloc[np.sort(idx)][list(features.FEATURES)].to_numpy(dtype=float)


def finalizar(df, vista, sigla, params, protocolo, ruta_csv, destino, extra=None):
    """Entrena con todo `df`, fija el umbral y guarda modelo.joblib + modelo.json."""
    from pgucc.modelado import datos
    t0 = time.time()
    umbral, en_cv = umbral_con_params(df, sigla, params, protocolo)
    X, y, _ = datos.X_y_grupos(df)
    modelo = catalogo.entrenar(sigla, X, y, protocolo.semilla, params=params)
    t_fit = time.time() - t0
    control = muestra_control(df, semilla=protocolo.semilla)
    meta = {
        "vista": vista, "modelo": sigla, "nombre": catalogo.info(sigla, protocolo.semilla)[0],
        "params": params, "params_texto": catalogo.texto_params(params),
        "umbral": umbral, "regla": "alarma si puntaje >= umbral",
        "puntaje": "predict_proba[:, 1]" if hasattr(modelo, "predict_proba") and sigla != "BASE"
        else "decision_function",
        "features": list(features.FEATURES),
        "entrenado_con": {"lote": protocolo.lote_entrenamiento, "filas": int(len(y)),
                          "positivos": int(y.sum()), "sesiones": int(df["session_id"].nunique())},
        "dataset": protocolo.dataset, "vista_csv_sha256": sha256_archivo(ruta_csv),
        "protocolo_sha256": protocolo.sha256, "semilla": protocolo.semilla,
        "tope_fpr": protocolo.tope_fpr, "validacion_con_params_finales": en_cv,
        "versiones": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                      "numpy": np.__version__, "joblib": joblib.__version__},
        "creado": time.strftime("%Y-%m-%d %H:%M:%S"), "t_entrenar_s": round(t_fit, 1),
        "control": {"X": control.tolist(), "puntaje": [float(x) for x in catalogo.puntaje(modelo, control)]},
    }
    if hasattr(modelo, "descripcion"):
        meta["detalle"] = modelo.descripcion()      # p. ej. la feature de la línea base
    meta.update(extra or {})
    os.makedirs(destino, exist_ok=True)
    joblib.dump(modelo, os.path.join(destino, "modelo.joblib"))
    with open(os.path.join(destino, "modelo.json"), "w") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
    return modelo, meta


def cargar(carpeta):
    """(modelo, meta). Avisa si la versión de scikit-learn no es la del entrenamiento.
    Si el modelo es la LSTM exportada (tipo lstm_numpy), devuelve un LSTMNumpy:
    solo necesita numpy."""
    with open(os.path.join(carpeta, "modelo.json")) as f:
        meta = json.load(f)
    if meta.get("tipo") == "lstm_numpy":
        from pgucc.lstm.numpy_red import LSTMNumpy
        return LSTMNumpy.desde_archivo(os.path.join(carpeta, "pesos.npz")), meta
    if meta["versiones"]["sklearn"] != sklearn.__version__:
        raise RuntimeError("el modelo se entrenó con scikit-learn {} y aquí hay {}".format(
            meta["versiones"]["sklearn"], sklearn.__version__))
    return joblib.load(os.path.join(carpeta, "modelo.joblib")), meta


def verificar(carpeta, tolerancia=1e-9):
    """Carga el modelo y comprueba que la muestra de control da los mismos
    puntajes. Devuelve (ok, diferencia_maxima, meta)."""
    modelo, meta = cargar(carpeta)
    X = np.asarray(meta["control"]["X"], dtype=float)
    esperado = np.asarray(meta["control"]["puntaje"])
    obtenido = puntuar(modelo, meta, X)
    dif = float(np.max(np.abs(obtenido - esperado)))
    if meta.get("tipo") == "lstm_numpy":
        tolerancia = max(tolerancia, 1e-5)     # float32 en PyTorch contra float64 en numpy
    return dif <= tolerancia, dif, meta


def puntuar(modelo, meta, X):
    """Puntaje de un modelo final: X son las 7 features (filas) o, para la LSTM,
    las secuencias crudas de pgucc.lstm.secuencias.construir."""
    if meta.get("tipo") == "lstm_numpy":
        return modelo.puntaje(X)
    return catalogo.puntaje(modelo, X)


def entrada(df, meta):
    """Lo que hay que darle a puntuar() para las filas de `df`."""
    if meta.get("tipo") == "lstm_numpy":
        from pgucc.lstm import secuencias
        return secuencias.construir(df, meta["ventanas"])
    return df[list(meta["features"])].to_numpy(dtype=float)
