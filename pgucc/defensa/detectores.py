"""
Un detector por vista, todos con la misma interfaz:

    det.puntuar([(puerto, t, feats), ...]) -> [puntaje, ...]
    det.umbral                              -> alarma si puntaje >= umbral

`feats` = {nombre: valor} de nucleo.features.calcular (la MISMA función que
armó el dataset). `t` = segundos (fin de la ventana); solo importa la
diferencia entre ventanas, para la LSTM.

- DetectorTabla: un modelo de scikit-learn sobre las 7 features de la ventana.
- DetectorSecuencia: la LSTM exportada (numpy). Guarda, por puerto, las
  últimas ventanas y arma la secuencia con la MISMA regla que
  pgucc.lstm.secuencias.construir: posiciones t, t−2, …, t−2(N−1) s; la que
  falta va en ceros con `presente` = 0.
"""

import json
import os

import numpy as np

from pgucc.modelado import artefactos
from pgucc.nucleo import features

VENTANA_S = 2.0


class DetectorTabla:
    def __init__(self, nombre, modelo, meta, umbral):
        self.nombre, self.modelo, self.meta, self.umbral = nombre, modelo, meta, float(umbral)
        self.columnas = list(meta["features"])

    def puntuar(self, filas):
        if not filas:
            return []
        X = np.array([[float(f[c]) for c in self.columnas] for _, _, f in filas], dtype=float)
        return [float(x) for x in artefactos.puntuar(self.modelo, self.meta, X)]


class DetectorSecuencia:
    def __init__(self, nombre, modelo, meta, umbral):
        self.nombre, self.modelo, self.meta, self.umbral = nombre, modelo, meta, float(umbral)
        self.n = int(meta["ventanas"])
        self._hist = {}           # puerto -> [(t, vector de 7)]

    def _secuencia(self, puerto, t):
        S = np.zeros((self.n, len(features.FEATURES) + 1), dtype=np.float64)
        hist = self._hist.get(puerto, [])
        for o in range(self.n):
            buscado = t - VENTANA_S * o
            for th, v in reversed(hist):
                if abs(th - buscado) < 0.5:
                    S[self.n - 1 - o, :-1] = v
                    S[self.n - 1 - o, -1] = 1.0
                    break
                if th < buscado - 0.5:
                    break
        return S

    def puntuar(self, filas):
        if not filas:
            return []
        S = []
        for puerto, t, f in filas:
            h = self._hist.setdefault(puerto, [])
            h.append((float(t), [float(f[c]) for c in features.FEATURES]))
            limite = float(t) - VENTANA_S * self.n - 1.0
            while h and h[0][0] < limite:
                h.pop(0)
            S.append(self._secuencia(puerto, float(t)))
        return [float(x) for x in self.modelo.puntaje(np.array(S))]


def un_hilo(modelo):
    """Fuerza n_jobs = 1 en el modelo (y en los pasos de un pipeline). Con ~12
    filas por ciclo, paralelizar no gana nada; y en el controlador, con la CPU
    saturada por un flood, los hilos de KNN (n_jobs = -1) hacían que un ciclo
    tardara hasta 2,3 s y atrasaban al colector (bitácora, 23)."""
    if hasattr(modelo, "get_params"):
        jobs = {k: 1 for k in modelo.get_params() if k == "n_jobs" or k.endswith("__n_jobs")}
        if jobs:
            modelo.set_params(**jobs)
    return modelo


def cargar(carpeta_final, defensa, umbrales=None, cache=None):
    """{vista: detector} según config/defensa.yaml. `umbrales` = el JSON de
    `pgucc umbrales-defensa` ({carpeta: {...}}), necesario si alguna vista usa
    umbral "margen". `cache` = {carpeta: (modelo, meta)} ya cargados: el
    defensor carga los modelos UNA vez al arrancar y por sesión solo crea
    detectores nuevos (cargar en medio de una sesión frena al colector)."""
    dets = {}
    for vista, pol in defensa.vistas.items():
        if cache is not None and pol.modelo in cache:
            modelo, meta = cache[pol.modelo]
        else:
            modelo, meta = artefactos.cargar(os.path.join(carpeta_final, pol.modelo))
            un_hilo(modelo)
            if cache is not None:
                cache[pol.modelo] = (modelo, meta)
        if pol.umbral == "margen":
            if not umbrales or pol.modelo not in umbrales:
                raise ValueError("{}: falta el umbral con margen de {} (corre `pgucc umbrales-defensa`)"
                                 .format(vista, pol.modelo))
            u = umbrales[pol.modelo]["umbral"]
        else:
            u = meta["umbral"]
        clase = DetectorSecuencia if meta.get("tipo") == "lstm_numpy" else DetectorTabla
        dets[vista] = clase(pol.modelo, modelo, meta, u)
    return dets


def leer_umbrales(ruta):
    if not os.path.exists(ruta):
        return None
    with open(ruta) as f:
        return json.load(f)
