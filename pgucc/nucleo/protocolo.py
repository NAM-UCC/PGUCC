"""
Protocolo de evaluación de la Parte 2 (config/modelado.yaml), validado.
Va aparte del experimento para que su sha256 no cambie.
"""

from dataclasses import dataclass
from typing import Tuple

from pgucc.nucleo import vistas

CLAVES = {"dataset", "lote_entrenamiento", "lote_prueba", "semilla", "k_externo",
          "k_interno", "tope_fpr", "vistas"}


class ErrorProtocolo(ValueError):
    pass


@dataclass(frozen=True)
class Protocolo:
    dataset: str
    lote_entrenamiento: str
    lote_prueba: str
    semilla: int
    k_externo: int
    k_interno: int
    tope_fpr: float
    vistas: Tuple[str, ...]
    sha256: str = ""


def desde_dict(d: dict, sha256: str = "") -> Protocolo:
    if not isinstance(d, dict):
        raise ErrorProtocolo("el protocolo debe ser un mapa")
    faltan, sobran = CLAVES - set(d), set(d) - CLAVES
    if faltan or sobran:
        raise ErrorProtocolo("claves: faltan {} sobran {}".format(sorted(faltan), sorted(sobran)))
    for c in ("dataset", "lote_entrenamiento", "lote_prueba"):
        if not isinstance(d[c], str) or not d[c] or "/" in d[c]:
            raise ErrorProtocolo("{} debe ser un nombre simple: {!r}".format(c, d[c]))
    if d["lote_entrenamiento"] == d["lote_prueba"]:
        raise ErrorProtocolo("el lote de prueba debe ser distinto del de entrenamiento")
    for c in ("semilla", "k_externo", "k_interno"):
        if not isinstance(d[c], int) or isinstance(d[c], bool):
            raise ErrorProtocolo("{} debe ser entero".format(c))
    if d["k_externo"] < 2 or d["k_interno"] < 2:
        raise ErrorProtocolo("k_externo y k_interno deben ser >= 2")
    if not isinstance(d["tope_fpr"], (int, float)) or not 0 < d["tope_fpr"] < 1:
        raise ErrorProtocolo("tope_fpr debe estar entre 0 y 1")
    vs = d["vistas"]
    if not isinstance(vs, list) or not vs or any(v not in vistas.NOMBRES for v in vs) \
            or len(set(vs)) != len(vs):
        raise ErrorProtocolo("vistas debe ser una lista sin repetir de {}".format(
            sorted(vistas.NOMBRES)))
    return Protocolo(d["dataset"], d["lote_entrenamiento"], d["lote_prueba"], d["semilla"],
                     d["k_externo"], d["k_interno"], float(d["tope_fpr"]), tuple(vs), sha256)
