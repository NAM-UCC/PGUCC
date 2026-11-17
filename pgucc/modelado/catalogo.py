"""
Catálogo de modelos de la Parte 2 (scikit-learn 0.24).

Cada entrada dice cómo construir el modelo, si necesita escalar las features y
cómo se compensa el desbalance (decisión: pesos de clase, sin filas sintéticas):

- `class_weight`: el modelo acepta class_weight='balanced' (LR, DT, RF, SVC).
- `sample_weight`: en 0.24 no trae class_weight, pero acepta pesos por fila al
  entrenar; se le pasan los pesos 'balanced' calculados aquí (HistGB, GNB).
- `ninguno`: no admite pesos en 0.24 (KNN, MLP); se reporta así.

Escalado: las features son tasas con colas enormes (0 a decenas de miles de
pps). Para los modelos sensibles a la escala (LR, SVC, KNN, MLP) se aplica
log1p y luego estandarización, DENTRO del pipeline: se ajusta solo con las
filas de entrenamiento de cada pliegue. Las 7 features no cambian; los árboles
y GNB no lo necesitan.

`puntaje(modelo, X)` da un número por fila, mayor = más probable ataque:
predict_proba si existe; si no, decision_function (SVC sin probability=True,
que haría 5 entrenamientos extra por cada ajuste).
"""

from collections import OrderedDict

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import RandomForestClassifier
import sklearn

if sklearn.__version__.startswith("0."):    # en 0.24 HistGB es experimental (el contenedor lstm usa 1.x)
    from sklearn.experimental import enable_hist_gradient_boosting  # noqa: F401
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from pgucc.nucleo import features

CLASS_WEIGHT, SAMPLE_WEIGHT, NINGUNO = "class_weight", "sample_weight", "ninguno"


class UmbralUnaFeature(BaseEstimator, ClassifierMixin):
    """Línea base: UNA feature usada directamente como puntaje. Al entrenar
    elige la feature y el sentido (más alto = ataque, o más bajo = ataque) con
    mejor PR-AUC en las filas de entrenamiento. Todo modelo tiene que ganarle."""

    def __init__(self, nombres=tuple(features.FEATURES)):
        self.nombres = nombres

    def fit(self, X, y, sample_weight=None):
        X = np.asarray(X, dtype=float)
        mejor = None
        for j in range(X.shape[1]):
            for signo in (1.0, -1.0):
                ap = average_precision_score(y, signo * X[:, j])
                if mejor is None or ap > mejor[0]:
                    mejor = (ap, j, signo)
        self.ap_entrenamiento_, self.columna_, self.signo_ = mejor
        self.feature_ = self.nombres[self.columna_]
        self.classes_ = np.array([0, 1])
        return self

    def decision_function(self, X):
        return self.signo_ * np.asarray(X, dtype=float)[:, self.columna_]

    def predict(self, X):     # solo para cumplir la interfaz; se usa el puntaje
        return (self.decision_function(X) > 0).astype(int)

    def descripcion(self):
        return "{} {}".format(self.feature_, "alto" if self.signo_ > 0 else "bajo")


def _escalado(modelo):
    return make_pipeline(FunctionTransformer(np.log1p, validate=False), StandardScaler(), modelo)


def _modelos(semilla, columnas=None):
    """{sigla: (nombre, constructor sin parámetros, balance)} en orden de la tabla."""
    s = semilla
    nombres = tuple(columnas or features.FEATURES)
    return OrderedDict([
        ("BASE", ("Umbral sobre una feature", lambda: UmbralUnaFeature(nombres), NINGUNO)),
        ("LR", ("Regresión logística", lambda: _escalado(LogisticRegression(
            class_weight="balanced", max_iter=2000, random_state=s)), CLASS_WEIGHT)),
        ("DT", ("Árbol de decisión", lambda: DecisionTreeClassifier(
            class_weight="balanced", random_state=s), CLASS_WEIGHT)),
        ("RF", ("Random Forest", lambda: RandomForestClassifier(
            n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=s), CLASS_WEIGHT)),
        ("HGB", ("Gradient Boosting (HistGB)", lambda: HistGradientBoostingClassifier(
            random_state=s), SAMPLE_WEIGHT)),
        ("GNB", ("Gaussian Naive Bayes", lambda: GaussianNB(), SAMPLE_WEIGHT)),
        ("SVC", ("Máquina de soporte (RBF)", lambda: _escalado(SVC(
            kernel="rbf", class_weight="balanced", random_state=s)), CLASS_WEIGHT)),
        ("KNN", ("K vecinos", lambda: _escalado(KNeighborsClassifier(
            n_neighbors=15, n_jobs=-1)), NINGUNO)),
        ("MLP", ("Red neuronal (MLP)", lambda: _escalado(MLPClassifier(
            hidden_layer_sizes=(32, 16), max_iter=500, early_stopping=True,
            random_state=s)), NINGUNO)),
    ])


SIGLAS = list(_modelos(0))

# Rejillas pequeñas (2.3): 3–6 combinaciones por modelo, sobre los parámetros que
# más cambian el comportamiento. Las claves son del estimador final; si el modelo
# es un pipeline (escalado), se les antepone el nombre del paso.
REJILLAS = {
    "BASE": {},
    "LR": {"C": [0.01, 0.1, 1.0, 10.0]},
    "DT": {"max_depth": [4, 8, None], "min_samples_leaf": [1, 20]},
    "RF": {"max_depth": [10, None], "min_samples_leaf": [1, 5]},
    "HGB": {"learning_rate": [0.05, 0.1], "max_leaf_nodes": [15, 31]},
    "GNB": {"var_smoothing": [1e-9, 1e-6, 1e-3]},
    "SVC": {"C": [0.3, 1.0, 3.0, 10.0]},
    "KNN": {"n_neighbors": [5, 15, 45], "weights": ["uniform", "distance"]},
    "MLP": {"hidden_layer_sizes": [(16,), (32, 16), (64, 32)], "alpha": [1e-4, 1e-2]},
}


def combinaciones(sigla):
    """Lista de dicts {parámetro: valor}, en orden determinista. [{}] si no hay rejilla."""
    import itertools
    rejilla = REJILLAS[sigla]
    claves = sorted(rejilla)
    return [dict(zip(claves, valores)) for valores in itertools.product(*(rejilla[c] for c in claves))]


def _aplicar(modelo, params):
    if not params:
        return modelo
    if hasattr(modelo, "steps"):
        paso = modelo.steps[-1][0]
        params = {"{}__{}".format(paso, k): v for k, v in params.items()}
    modelo.set_params(**params)
    return modelo


def texto_params(params):
    return ", ".join("{}={}".format(k, v) for k, v in sorted(params.items())) or "por defecto"


def info(sigla, semilla):
    """(nombre, balance) de un modelo del catálogo."""
    nombre, _, balance = _modelos(semilla)[sigla]
    return nombre, balance


def construir(sigla, semilla, columnas=None, params=None):
    """Un modelo nuevo, sin entrenar, con `params` de su rejilla si se dan."""
    try:
        _, fabrica, _ = _modelos(semilla, columnas)[sigla]
    except KeyError:
        raise ValueError("modelo desconocido {!r}; son {}".format(sigla, SIGLAS))
    return _aplicar(fabrica(), params)


def pesos_balanceados(y):
    """Pesos 'balanced' por fila: n / (2 · n_clase). Cada clase pesa lo mismo."""
    y = np.asarray(y)
    n, n1 = len(y), int(y.sum())
    n0 = n - n1
    if n0 == 0 or n1 == 0:
        raise ValueError("hacen falta las dos clases para balancear")
    return np.where(y == 1, n / (2.0 * n1), n / (2.0 * n0))


def entrenar(sigla, X, y, semilla, columnas=None, params=None):
    """Construye y entrena el modelo aplicando su forma de balancear."""
    modelo = construir(sigla, semilla, columnas, params)
    _, balance = info(sigla, semilla)
    if balance == SAMPLE_WEIGHT:
        modelo.fit(X, y, sample_weight=pesos_balanceados(y))
    else:
        modelo.fit(X, y)
    return modelo


def puntaje(modelo, X):
    """Mayor = más probable ataque."""
    if hasattr(modelo, "predict_proba") and not isinstance(modelo, UmbralUnaFeature):
        try:
            return modelo.predict_proba(X)[:, 1]
        except AttributeError:      # SVC sin probability=True expone el método pero falla
            pass
    return modelo.decision_function(X)
