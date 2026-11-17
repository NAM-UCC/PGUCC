"""
Estadística de la Parte 2 (2.4), con biblioteca estándar.

- Bootstrap por SESIONES: se re-muestrean sesiones enteras con reemplazo (nunca
  filas sueltas, porque las ventanas de una sesión no son independientes). Cada
  re-muestreo es una lista de session_id, y la métrica se recalcula sobre las
  filas de esas sesiones. El intervalo al 95 % son los percentiles 2,5 y 97,5.
- Wilcoxon de rangos con signo, pareado y EXACTO: se compara una métrica por
  sesión entre dos modelos. Las diferencias nulas se descartan (variante de
  Wilcoxon). Con empates en |d| los rangos se promedian, y la distribución
  exacta se calcula con programación dinámica sobre los rangos dobles (enteros),
  así sigue siendo exacta. p bilateral.
"""

import math
import random
from typing import Dict, List, Sequence


def remuestreos(sesiones: Sequence[str], n: int, semilla: int) -> List[List[str]]:
    """n re-muestreos de sesiones con reemplazo, del mismo tamaño. Deterministas."""
    base = sorted(sesiones)
    if not base:
        raise ValueError("no hay sesiones")
    azar = random.Random(semilla)
    return [[base[azar.randrange(len(base))] for _ in base] for _ in range(n)]


def percentil(valores: Sequence[float], q: float) -> float:
    """Percentil q (0–100) con interpolación lineal (como numpy por defecto)."""
    vs = sorted(valores)
    if not vs:
        raise ValueError("sin valores")
    pos = (len(vs) - 1) * q / 100.0
    i = int(math.floor(pos))
    j = min(i + 1, len(vs) - 1)
    return vs[i] + (vs[j] - vs[i]) * (pos - i)


def intervalo(valores: Sequence[float], nivel: float = 95.0) -> Dict[str, float]:
    a = (100.0 - nivel) / 2
    return {"bajo": percentil(valores, a), "alto": percentil(valores, 100.0 - a),
            "mediana": percentil(valores, 50.0)}


def _rangos(valores: Sequence[float]) -> List[float]:
    """Rangos 1..n con empates promediados."""
    orden = sorted(range(len(valores)), key=lambda i: valores[i])
    r = [0.0] * len(valores)
    i = 0
    while i < len(orden):
        j = i
        while j + 1 < len(orden) and valores[orden[j + 1]] == valores[orden[i]]:
            j += 1
        for k in range(i, j + 1):
            r[orden[k]] = (i + j) / 2.0 + 1
        i = j + 1
    return r


def wilcoxon(a: Sequence[float], b: Sequence[float]) -> Dict[str, float]:
    """Wilcoxon pareado exacto de a contra b. Devuelve n (pares no nulos),
    w_mas (suma de rangos con a > b), w_menos, w = min de las dos, p bilateral
    y cuántas veces gana, empata y pierde a."""
    if len(a) != len(b):
        raise ValueError("las muestras deben ser pareadas")
    d = [x - y for x, y in zip(a, b)]
    gana = sum(1 for x in d if x > 0)
    pierde = sum(1 for x in d if x < 0)
    nz = [x for x in d if x != 0]
    n = len(nz)
    out = {"n": n, "gana": gana, "empata": len(d) - n, "pierde": pierde}
    if n == 0:
        out.update(w_mas=0.0, w_menos=0.0, w=0.0, p=1.0)
        return out
    r = _rangos([abs(x) for x in nz])
    w_mas = sum(ri for ri, x in zip(r, nz) if x > 0)
    w_menos = sum(ri for ri, x in zip(r, nz) if x < 0)
    # Distribución exacta de W+ bajo H0: cada rango entra con signo + o – con
    # probabilidad 1/2. Rangos dobles para que sean enteros (los empates dan .5).
    dobles = [int(round(2 * ri)) for ri in r]
    total = sum(dobles)
    cuenta = [0] * (total + 1)
    cuenta[0] = 1
    for v in dobles:
        for s in range(total, v - 1, -1):
            cuenta[s] += cuenta[s - v]
    casos = 2 ** n
    obs = int(round(2 * w_mas))
    centro = total / 2.0
    dist = abs(obs - centro)
    extremos = sum(c for s, c in enumerate(cuenta) if abs(s - centro) >= dist - 1e-9)
    out.update(w_mas=w_mas, w_menos=w_menos, w=min(w_mas, w_menos), p=min(1.0, extremos / casos))
    return out
