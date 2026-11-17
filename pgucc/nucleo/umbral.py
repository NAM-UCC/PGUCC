"""
Umbral de operación y métricas en un umbral (Parte 2). Biblioteca estándar:
el defensor (Parte 3) aplicará la misma regla `puntaje >= umbral`.

El umbral se elige con un presupuesto de falsas alarmas: entre los umbrales
cuya tasa de falsos positivos sobre las ventanas normales no pasa de
`tope_fpr`, el que detecta MÁS ataques y, a igualdad, el MÁS ALTO (el de menos
falsas alarmas). Así no se gasta el presupuesto si no hace falta: con un
modelo que separa perfecto, el umbral queda en el ataque de menor puntaje.
Los empates cuentan como alarma (`>=`), así que un valor repetido entre los
negativos nunca se cuela por debajo del tope.
"""

import math
from typing import Dict, Sequence


class ErrorUmbral(ValueError):
    pass


def umbral_por_fpr(puntajes: Sequence[float], y: Sequence[int], tope_fpr: float) -> float:
    """Umbral de máximo recall con FPR <= tope_fpr y, a igualdad, el más alto.

    Con n negativos se permiten k = floor(tope_fpr * n) falsas alarmas. El
    (k+1)-ésimo negativo más alto, v, NO puede ser alarma, así que el umbral
    tiene que quedar por encima de v: con cualquier t > v el recall máximo se
    logra detectando todos los positivos > v. El más alto de esos umbrales es
    el menor puntaje POSITIVO > v. Si no hay positivos > v, no se detecta nada
    con el tope: el umbral queda apenas por encima del mayor puntaje."""
    if not 0 <= tope_fpr < 1:
        raise ErrorUmbral("tope_fpr fuera de [0, 1): {}".format(tope_fpr))
    todos = [float(p) for p in puntajes]
    if any(math.isnan(p) for p in todos):
        raise ErrorUmbral("hay puntajes NaN")
    neg = sorted((p for p, e in zip(todos, y) if int(e) == 0), reverse=True)
    if not neg:
        raise ErrorUmbral("no hay ventanas negativas para fijar el umbral")
    k = int(math.floor(tope_fpr * len(neg) + 1e-9))     # k < n porque tope < 1
    v = neg[k]
    pos_arriba = [p for p, e in zip(todos, y) if int(e) == 1 and p > v]
    return min(pos_arriba) if pos_arriba else _encima(max(todos))


def _encima(x: float) -> float:
    """El menor float mayor que x (math.nextafter no existe en Python 3.8)."""
    if hasattr(math, "nextafter"):
        return math.nextafter(x, math.inf)
    return x + max(abs(x), 1.0) * 2.0 ** -52


def matriz(puntajes: Sequence[float], y: Sequence[int], umbral: float) -> Dict[str, float]:
    """Matriz de confusión y métricas con la regla `puntaje >= umbral`."""
    vp = fp = vn = fn = 0
    for p, e in zip(puntajes, y):
        alarma = float(p) >= umbral
        if int(e) == 1:
            vp, fn = vp + alarma, fn + (not alarma)
        else:
            fp, vn = fp + alarma, vn + (not alarma)
    precision = vp / (vp + fp) if vp + fp else 0.0
    recall = vp / (vp + fn) if vp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"vp": vp, "fp": fp, "vn": vn, "fn": fn, "precision": precision, "recall": recall,
            "f1": f1, "fpr": fp / (fp + vn) if fp + vn else 0.0}


def precision_promedio(puntajes: Sequence[float], y: Sequence[int]) -> float:
    """PR-AUC como precisión promedio (la definición de average_precision_score
    de sklearn): sum (R_n - R_{n-1}) P_n sobre los umbrales distintos."""
    pares = sorted(zip((float(p) for p in puntajes), (int(e) for e in y)), key=lambda t: -t[0])
    total_pos = sum(e for _, e in pares)
    if total_pos == 0:
        raise ErrorUmbral("no hay positivos: la PR-AUC no está definida")
    ap, vp, vistos, i = 0.0, 0, 0, 0
    while i < len(pares):
        j = i
        while j < len(pares) and pares[j][0] == pares[i][0]:
            vp += pares[j][1]
            j += 1
        vistos = j
        nuevos = sum(e for _, e in pares[i:j])
        if nuevos:
            ap += (nuevos / total_pos) * (vp / vistos)
        i = j
    return ap


def umbral_con_margen(puntajes: Sequence[float], y: Sequence[int], tope_fpr: float) -> Dict[str, float]:
    """Umbral en el PUNTO MEDIO del hueco (Parte 3; ver la bitácora, error 12).

    `umbral_por_fpr` deja el umbral pegado al ataque más débil conocido (`alto`).
    Aquí se busca `bajo` = el puntaje negativo más alto por debajo de `alto` (la
    ventana normal más alta que NO entra en alarma) y el umbral va al medio. En
    los datos de entrenamiento da la misma matriz de confusión (entre `bajo` y
    `alto` no hay puntajes de ninguna clase), pero deja margen hacia ataques más
    suaves que los vistos. Si no hay ninguna ventana normal por debajo, queda `alto`."""
    alto = umbral_por_fpr(puntajes, y, tope_fpr)
    if not any(int(e) == 1 and float(p) >= alto for p, e in zip(puntajes, y)):
        # Con el tope no se detecta ningún ataque: no hay hueco que aprovechar.
        return {"umbral": alto, "bajo": None, "alto": alto, "hueco": 0.0}
    debajo = [float(p) for p, e in zip(puntajes, y) if int(e) == 0 and float(p) < alto]
    if not debajo:
        return {"umbral": alto, "bajo": None, "alto": alto, "hueco": 0.0}
    bajo = max(debajo)
    return {"umbral": (bajo + alto) / 2.0, "bajo": bajo, "alto": alto, "hueco": alto - bajo}
