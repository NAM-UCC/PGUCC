"""
Regla para elegir el ganador de una vista (decisión del usuario, 2026-11-17).

1. Se ordena por la PR-AUC del PEOR pliegue: un buen promedio no puede esconder
   un pliegue colapsado (en D3 los árboles daban 0,79 global y 0,016 en un pliegue).
2. Empate: los que quedan a menos de `tolerancia` (0,02) del mejor peor-pliegue.
   Entre ellos gana el de MENOS falsas alarmas sobre la víctima.
3. Si siguen empatados, el MÁS LIVIANO (ms de predicción por 1000 ventanas).

La línea base compite como uno más: si gana, se dice.
También sirve para el ajuste interno de hiperparámetros (`mejor_combinacion`).
"""

from typing import Dict, List, Optional, Sequence

TOLERANCIA = 0.02


def peor(valores: Sequence[Optional[float]]) -> float:
    vs = [v for v in valores if v is not None]
    if not vs:
        raise ValueError("sin pliegues con positivos")
    return min(vs)


def elegir(candidatos: Dict[str, dict], tolerancia: float = TOLERANCIA) -> dict:
    """candidatos: {sigla: {"peor": float, "fp_victima": int, "ms": float}}.
    Devuelve {"ganador", "empatados", "orden", "motivo"}."""
    if not candidatos:
        raise ValueError("no hay candidatos")
    orden = sorted(candidatos, key=lambda s: (-candidatos[s]["peor"], candidatos[s]["fp_victima"],
                                              candidatos[s]["ms"], s))
    tope = candidatos[orden[0]]["peor"]
    empatados = [s for s in orden if tope - candidatos[s]["peor"] < tolerancia]
    menos_fp = min(candidatos[s]["fp_victima"] for s in empatados)
    por_fp = [s for s in empatados if candidatos[s]["fp_victima"] == menos_fp]
    ganador = min(por_fp, key=lambda s: (candidatos[s]["ms"], s))
    if len(empatados) == 1:
        motivo = "mejor peor pliegue ({:.3f})".format(tope)
    elif len(por_fp) == 1:
        motivo = "empate en peor pliegue con {}; menos falsas alarmas sobre la víctima ({})".format(
            ", ".join(s for s in empatados if s != ganador), menos_fp)
    else:
        motivo = "empate en peor pliegue y en falsas alarmas sobre la víctima con {}; el más liviano".format(
            ", ".join(s for s in por_fp if s != ganador))
    return {"ganador": ganador, "empatados": empatados, "orden": orden, "motivo": motivo}


def mejor_combinacion(puntajes: List[Sequence[float]], tolerancia: float = TOLERANCIA) -> int:
    """Ajuste interno: puntajes[i] = PR-AUC de la combinación i en cada pliegue
    interno. Gana el mejor peor pliegue; a menos de `tolerancia`, el de mejor
    media; si sigue el empate, la primera (la rejilla va de simple a compleja
    donde se pudo). Devuelve el índice."""
    if not puntajes:
        raise ValueError("no hay combinaciones")
    peores = [peor(p) for p in puntajes]
    tope = max(peores)
    cerca = [i for i, v in enumerate(peores) if tope - v < tolerancia]
    medias = {i: sum(puntajes[i]) / len(puntajes[i]) for i in cerca}
    return max(cerca, key=lambda i: (medias[i], -i))


def elegir_d4(candidatos: Dict[str, dict], conservador: str) -> dict:
    """Regla fijada por el usuario el 2026-11-17, ANTES de ver el lote de ajuste
    (docs/PLAN_PARTE3.md §1): gana el candidato con MENOS bloqueos sobre hosts
    legítimos, siempre que bloquee AL MENOS tantos ataques como el otro. Si
    ninguno domina (uno bloquea más ataques pero también más legítimos, o
    empatan en todo), gana el `conservador` (KNN).

    candidatos: {nombre: {"ataques_bloqueados": int, "bloqueos_legitimos": int}}."""
    if len(candidatos) != 2 or conservador not in candidatos:
        raise ValueError("hacen falta exactamente dos candidatos, uno de ellos el conservador")
    a, b = sorted(candidatos)

    def domina(x, y):
        cx, cy = candidatos[x], candidatos[y]
        return (cx["bloqueos_legitimos"] < cy["bloqueos_legitimos"]
                and cx["ataques_bloqueados"] >= cy["ataques_bloqueados"])
    if domina(a, b):
        return {"ganador": a, "motivo": "menos bloqueos sobre legítimos sin bloquear menos ataques"}
    if domina(b, a):
        return {"ganador": b, "motivo": "menos bloqueos sobre legítimos sin bloquear menos ataques"}
    return {"ganador": conservador, "motivo": "ninguno domina: gana el conservador"}
