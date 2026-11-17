"""
Pliegues por sesión, estratificados (Parte 2).

scikit-learn 0.24 (la versión del controlador) no trae StratifiedGroupKFold,
así que se implementa aquí, con la biblioteca estándar y de forma determinista:
la misma semilla da los mismos pliegues en Python 3.8, 3.10 y 3.14.

Reglas:
- Una sesión entera cae en UN solo pliegue (nunca a ambos lados).
- Cada pliegue tiene al menos una sesión con positivos; si no alcanzan, error.
- Las sesiones con positivos se reparten primero para igualar CUÁNTAS hay en
  cada pliegue (las métricas por sesión dependen de eso) y luego los positivos;
  las que no tienen positivos, para igualar filas.

Entrada: {session_id: (n_filas, n_positivos)}.
"""

import random
from typing import Dict, List, Sequence, Tuple

Conteos = Dict[str, Tuple[int, int]]


class ErrorPliegues(ValueError):
    pass


def pliegues(conteos: Conteos, k: int, semilla: int) -> List[List[str]]:
    """Reparte las sesiones en k pliegues. Devuelve k listas ordenadas de ids."""
    if k < 2:
        raise ErrorPliegues("k debe ser >= 2: {}".format(k))
    for sid, (filas, pos) in conteos.items():
        if filas < 0 or pos < 0 or pos > filas:
            raise ErrorPliegues("conteo inválido para {}: {}".format(sid, (filas, pos)))
    con_pos = [s for s in sorted(conteos) if conteos[s][1] > 0]
    sin_pos = [s for s in sorted(conteos) if conteos[s][1] == 0]
    if len(con_pos) < k:
        raise ErrorPliegues("hay {} sesiones con positivos y se piden {} pliegues"
                            .format(len(con_pos), k))
    azar = random.Random(semilla)
    azar.shuffle(con_pos)
    azar.shuffle(sin_pos)

    grupos = [[] for _ in range(k)]
    pos = [0] * k
    filas = [0] * k

    # Positivas, de la que más aporta a la que menos (el orden barajado desempata):
    # cada una va al pliegue con menos sesiones positivas y, a igualdad, menos positivos.
    orden = sorted(range(len(con_pos)), key=lambda i: (-conteos[con_pos[i]][1], i))
    for n, i in enumerate(orden):
        sid = con_pos[i]
        # Las k primeras van una a cada pliegue: así ninguno queda sin positivos.
        j = n if n < k else min(range(k), key=lambda g: (len(grupos[g]), pos[g], g))
        grupos[j].append(sid)
        pos[j] += conteos[sid][1]
        filas[j] += conteos[sid][0]

    # Sin positivos: al pliegue con menos filas.
    for sid in sin_pos:
        j = min(range(k), key=lambda g: (filas[g], len(grupos[g]), g))
        grupos[j].append(sid)
        filas[j] += conteos[sid][0]
    return [sorted(g) for g in grupos]


def particiones(grupos: Sequence[Sequence[str]]) -> List[Tuple[List[str], List[str]]]:
    """[(sesiones_para_entrenar, sesiones_para_validar)] por pliegue."""
    out = []
    for i, val in enumerate(grupos):
        ent = sorted(s for j, g in enumerate(grupos) if j != i for s in g)
        out.append((ent, sorted(val)))
    return out


def semilla_interna(semilla: int, pliegue: int) -> int:
    """Semilla de los pliegues internos (ajuste de hiperparámetros) del pliegue
    externo `pliegue`: distinta por pliegue y reproducible."""
    return semilla * 1000 + pliegue + 1


def anidados(conteos: Conteos, k_externo: int, k_interno: int, semilla: int):
    """Validación anidada: por cada pliegue externo, (entrenar, validar, internos),
    donde `internos` son las particiones del ajuste, hechas SOLO con las sesiones
    de entrenamiento de ese pliegue."""
    out = []
    for i, (ent, val) in enumerate(particiones(pliegues(conteos, k_externo, semilla))):
        sub = {s: conteos[s] for s in ent}
        internos = particiones(pliegues(sub, k_interno, semilla_interna(semilla, i)))
        out.append((ent, val, internos))
    return out


def resumen(conteos: Conteos, grupos: Sequence[Sequence[str]]) -> List[dict]:
    """Por pliegue: sesiones, sesiones con positivos, filas y positivos."""
    out = []
    for g in grupos:
        out.append({
            "sesiones": len(g),
            "sesiones_positivas": sum(1 for s in g if conteos[s][1] > 0),
            "filas": sum(conteos[s][0] for s in g),
            "positivos": sum(conteos[s][1] for s in g),
        })
    return out
