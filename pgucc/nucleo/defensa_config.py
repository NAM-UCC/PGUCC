"""config/defensa.yaml validado (Parte 3)."""

from typing import Dict, NamedTuple, Tuple

from pgucc.nucleo import vistas as V

PROTOCOLOS = ("tcp", "udp", "icmp", "ip")
MODOS = ("bloquear", "observar")
UMBRALES = ("margen", "modelo")


class ErrorDefensa(ValueError):
    pass


class Politica(NamedTuple):
    modelo: str
    umbral: str
    confirmar: int
    bloquear: Tuple[str, ...]
    duracion_s: float


class Defensa(NamedTuple):
    modo: str
    prioridad: Tuple[str, ...]
    duracion_max_s: float
    vistas: Dict[str, Politica]       # en orden de prioridad


def desde_dict(d) -> Defensa:
    if not isinstance(d, dict):
        raise ErrorDefensa("la configuración debe ser un mapa")
    sobran = set(d) - {"modo", "prioridad", "duracion_max_s", "vistas"}
    if sobran:
        raise ErrorDefensa("claves desconocidas: {}".format(sorted(sobran)))
    modo = d.get("modo", "bloquear")
    if modo not in MODOS:
        raise ErrorDefensa("modo debe ser uno de {}".format(MODOS))
    vs = d.get("vistas") or {}
    if not isinstance(vs, dict) or not vs:
        raise ErrorDefensa("hace falta al menos una vista")
    prioridad = list(d.get("prioridad") or vs)
    if set(prioridad) != set(vs) or len(prioridad) != len(set(prioridad)):
        raise ErrorDefensa("prioridad debe nombrar cada vista una vez: {} contra {}".format(
            prioridad, sorted(vs)))
    dmax = float(d.get("duracion_max_s", 480))
    pols = {}
    for v in prioridad:
        if v not in V.NOMBRES:
            raise ErrorDefensa("vista desconocida: {}".format(v))
        p = vs[v]
        faltan = {"modelo", "umbral", "confirmar", "bloquear", "duracion_s"} - set(p)
        if faltan:
            raise ErrorDefensa("{}: faltan {}".format(v, sorted(faltan)))
        if p["umbral"] not in UMBRALES:
            raise ErrorDefensa("{}: umbral debe ser uno de {}".format(v, UMBRALES))
        if not isinstance(p["confirmar"], int) or p["confirmar"] < 1:
            raise ErrorDefensa("{}: confirmar debe ser un entero >= 1".format(v))
        prot = tuple(p["bloquear"] or ())
        if not prot or any(x not in PROTOCOLOS for x in prot):
            raise ErrorDefensa("{}: bloquear debe ser una lista de {}".format(v, PROTOCOLOS))
        dur = float(p["duracion_s"])
        if not 0 < dur <= dmax:
            raise ErrorDefensa("{}: duracion_s debe estar en (0, duracion_max_s]".format(v))
        if not isinstance(p["modelo"], str) or not p["modelo"] or "/" in p["modelo"]:
            raise ErrorDefensa("{}: modelo debe ser un nombre de carpeta".format(v))
        pols[v] = Politica(p["modelo"], p["umbral"], p["confirmar"], prot, dur)
    return Defensa(modo, tuple(prioridad), dmax, pols)
