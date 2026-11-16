"""
Reglas puras de la fusión (incremento 1.6): qué sesiones entran al dataset y
cómo se convierten sus filas en las vistas D1–D4.

Admisión (contrato de datos, "Qué acepta la fusión"):
- estado `completa`, origen `automatico`, sin defensa, validación `ok`;
- grabada con el mismo experimento (sha256 de config/experimento.yaml);
- huella no repetida: si un plan se grabó bien dos veces, entra la primera;
- ninguna huella compartida entre lotes: eso ya no es "rechazar una sesión"
  sino un experimento mal armado, y la fusión entera se aborta.
"""

from typing import Dict, Iterable, List, Optional, Tuple

from pgucc.nucleo import features, vistas
from pgucc.nucleo.huella import compartidas

META = ["lote", "session_id", "host", "dpid", "port", "win_inicio", "win_fin", "t_rel"]
VERDAD = ["label_ataque", "label_victim", "role", "attack_type", "traffic_type", "transition"]
COLUMNAS_MAESTRO = META + list(features.FEATURES) + VERDAD
COLUMNAS_VISTA = META + list(features.FEATURES) + ["label"] + VERDAD

# Una vista necesita positivos en ≥ 2 sesiones de entrenamiento para validar
# separando por sesión (LOGO), y ≥ 1 en prueba para la evaluación final.
MIN_SESIONES_POSITIVAS = 2


class ErrorFusion(ValueError):
    pass


def motivo_rechazo(info: dict, experimento_sha256: str) -> Optional[str]:
    """`info` = sesion.json + {"validacion": estado | None}. None si se admite."""
    if info.get("estado") != "completa":
        return "estado:{}".format(info.get("estado"))
    if info.get("origen") != "automatico":
        return "origen:{}".format(info.get("origen"))
    if info.get("defensa_activa"):
        return "defensa_activa"
    if info.get("validacion") != "ok":
        return "validacion:{}".format(info.get("validacion"))
    if info.get("experimento_sha256") != experimento_sha256:
        return "otro_experimento"
    return None


def admitir(infos: Iterable[dict], experimento_sha256: str) -> Tuple[List[dict], Dict[str, str]]:
    """Devuelve (aceptadas, {session_id: motivo}) y lanza ErrorFusion si dos
    lotes comparten huella entre las aceptadas."""
    aceptadas, rechazadas, vistas_huella = [], {}, {}
    for info in sorted(infos, key=lambda i: (i.get("lote", ""), i.get("inicio_ts", 0))):
        sid = info["session_id"]
        m = motivo_rechazo(info, experimento_sha256)
        clave = (info.get("lote"), info["huella"])      # repetida DENTRO del lote
        if m is None and clave in vistas_huella:
            m = "huella_repetida:{}".format(vistas_huella[clave])
        if m:
            rechazadas[sid] = m
            continue
        vistas_huella[clave] = sid
        aceptadas.append(info)
    por_lote = {}
    for info in aceptadas:
        por_lote.setdefault(info["lote"], []).append(info["huella"])
    cruzadas = compartidas(por_lote)
    if cruzadas:
        raise ErrorFusion("huellas compartidas entre lotes: {}".format(cruzadas))
    return aceptadas, rechazadas


def fila_dataset(fila: dict, lote: str, inicio_ts: float) -> dict:
    """Fila del maestro de una sesión -> fila del dataset (features recalculadas
    con la implementación única)."""
    d = {k: fila[k] for k in META if k in fila}
    d["lote"] = lote
    d["t_rel"] = round(float(fila["win_inicio"]) - float(inicio_ts), 3)
    d.update({k: round(v, 4) for k, v in features.desde_fila(fila).items()})
    for k in VERDAD:
        d[k] = fila[k]
    return d


class Conteo:
    """Filas, positivos y sesiones con positivos, por vista y lote."""

    def __init__(self):
        self.c = {}

    def sumar(self, vista: str, lote: str, sid: str, positivo: bool, tipo: str = ""):
        x = self.c.setdefault(vista, {}).setdefault(
            lote, {"filas": 0, "positivos": 0, "sesiones_positivas": set(), "por_tipo": {}})
        x["filas"] += 1
        if positivo:
            x["positivos"] += 1
            x["sesiones_positivas"].add(sid)
            if tipo:
                x["por_tipo"][tipo] = x["por_tipo"].get(tipo, 0) + 1

    def resumen(self, roles_lote: Dict[str, str]) -> dict:
        out = {}
        for vista, por_lote in sorted(self.c.items()):
            out[vista] = {}
            for lote, x in sorted(por_lote.items()):
                sp = sorted(x["sesiones_positivas"])
                minimo = MIN_SESIONES_POSITIVAS if roles_lote.get(lote) == "entrenamiento" else 1
                r = {"filas": x["filas"], "positivos": x["positivos"],
                     "negativos": x["filas"] - x["positivos"],
                     "por_tipo": dict(sorted(x["por_tipo"].items())),
                     "sesiones_positivas": len(sp), "apta": len(sp) >= minimo}
                if not r["apta"]:
                    r["aviso"] = "positivos en {} sesión(es); hacen falta {}".format(len(sp), minimo)
                out[vista][lote] = r
        return out


def repartir(filas: Iterable[dict], lote: str, sid: str, inicio_ts: float, conteo: Conteo,
             excluir_transiciones: bool = True) -> Tuple[List[dict], Dict[str, List[dict]], dict]:
    """Filas útiles al maestro y a cada vista. Devuelve (maestro, {vista: filas},
    descartadas {huecos, transicion})."""
    maestro, por_vista = [], {v: [] for v in vistas.NOMBRES}
    descartadas = {"huecos": 0, "transicion": 0}
    for r in filas:
        if not vistas.util(r, excluir_transiciones):
            descartadas["huecos" if int(r.get("muestreo_ok", 1)) != 1 else "transicion"] += 1
            continue
        d = fila_dataset(r, lote, inicio_ts)
        maestro.append(d)
        conteo.sumar("maestro", lote, sid, int(r["label_ataque"]) == 1, r["attack_type"])
        for v in vistas.NOMBRES:
            label = vistas.clasificar(r, v)
            if label is None:
                continue
            por_vista[v].append(dict(d, label=label))
            conteo.sumar(v, lote, sid, label == 1, r["attack_type"])
    return maestro, por_vista, descartadas
