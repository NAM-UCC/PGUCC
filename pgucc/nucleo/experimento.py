"""
Configuración de un experimento (lo que dice config/experimento.yaml), validada.

Puro: recibe el dict ya leído y el sha256 del archivo; leer el YAML es cosa de
un adaptador. Lanza `ErrorExperimento` con un mensaje claro ante cualquier
problema, antes de tocar la red.
"""

from typing import Optional, Dict, NamedTuple, Tuple

from pgucc.nucleo import catalogo


class ErrorExperimento(ValueError):
    pass


Rango = Tuple[float, float]


class Lote(NamedTuple):
    nombre: str
    rol: str                       # 'entrenamiento' | 'prueba'
    semilla: int
    n_sesiones: int
    min_sesiones_por_tipo: int
    defensa: Optional[str] = None  # Parte 3: 'observar' | 'bloquear' (defensor activo)


class Legitimo(NamedTuple):
    tipos: Tuple[str, ...]
    iperf_mbps: Rango
    http_intervalo_s: Rango
    ping_intervalo_s: Rango
    encendido_s: Rango             # tráfico intermitente
    apagado_s: Rango
    fc_prob_por_sesion: float      # flash crowd
    fc_clientes: Tuple[int, int]
    fc_dur_s: Rango
    fc_intervalo_s: Rango


class Experimento(NamedTuple):
    sha256: str
    duracion_s: int
    calentamiento_s: int
    margen_final_s: int
    ataques_por_sesion: Tuple[int, int]
    ataque_dur_s: Rango
    separacion_min_s: float
    prob_sin_ataque: float
    tipos_ataque: Tuple[str, ...]
    tasa_pps: Rango
    tasa_baja_pps: Rango
    legitimo: Legitimo
    lotes: Dict[str, Lote]


ROLES_LOTE = ("entrenamiento", "prueba")


def desde_dict(d: dict, sha256: str = "") -> Experimento:
    if not isinstance(d, dict):
        raise ErrorExperimento("el experimento debe ser un mapeo")
    try:
        leg = d["legitimo"]
        fc = leg["flash_crowd"]
        inter = leg["intermitente"]
        legitimo = Legitimo(
            tipos=tuple(leg["tipos"]),
            iperf_mbps=_rango(leg["iperf_mbps"], "legitimo.iperf_mbps"),
            http_intervalo_s=_rango(leg["http_intervalo_s"], "legitimo.http_intervalo_s"),
            ping_intervalo_s=_rango(leg["ping_intervalo_s"], "legitimo.ping_intervalo_s"),
            encendido_s=_rango(inter["encendido_s"], "intermitente.encendido_s"),
            apagado_s=_rango(inter["apagado_s"], "intermitente.apagado_s"),
            fc_prob_por_sesion=float(fc["prob_por_sesion"]),
            fc_clientes=tuple(int(x) for x in _rango(fc["clientes"], "flash_crowd.clientes")),
            fc_dur_s=_rango(fc["dur_s"], "flash_crowd.dur_s"),
            fc_intervalo_s=_rango(fc["intervalo_s"], "flash_crowd.intervalo_s"),
        )
        lotes = {}
        for nombre, l in d["lotes"].items():
            lotes[nombre] = Lote(nombre, l["rol"], int(l["semilla"]), int(l["n_sesiones"]),
                                 int(l["min_sesiones_por_tipo"]), l.get("defensa"))
        exp = Experimento(
            sha256=sha256,
            duracion_s=int(d["duracion_s"]),
            calentamiento_s=int(d["calentamiento_s"]),
            margen_final_s=int(d.get("margen_final_s", 5)),
            ataques_por_sesion=tuple(int(x) for x in _rango(d["ataques_por_sesion"], "ataques_por_sesion")),
            ataque_dur_s=_rango(d["ataque_dur_s"], "ataque_dur_s"),
            separacion_min_s=float(d.get("separacion_min_s", 5)),
            prob_sin_ataque=float(d["prob_sin_ataque"]),
            tipos_ataque=tuple(d["tipos_ataque"]),
            tasa_pps=_rango(d["tasa_pps"], "tasa_pps"),
            tasa_baja_pps=_rango(d["tasa_baja_pps"], "tasa_baja_pps"),
            legitimo=legitimo,
            lotes=lotes,
        )
    except KeyError as e:
        raise ErrorExperimento("falta la clave {}".format(e))
    except (TypeError, AttributeError) as e:
        raise ErrorExperimento("formato inválido: {}".format(e))
    _validar(exp)
    return exp


def _rango(v, nombre) -> Rango:
    if not isinstance(v, (list, tuple)) or len(v) != 2:
        raise ErrorExperimento("{} debe ser [min, max]".format(nombre))
    lo, hi = float(v[0]), float(v[1])
    if lo > hi:
        raise ErrorExperimento("{}: min ({}) > max ({})".format(nombre, lo, hi))
    if lo < 0:
        raise ErrorExperimento("{}: no puede ser negativo".format(nombre))
    return (lo, hi)


def _validar(e: Experimento):
    if e.duracion_s < 60:
        raise ErrorExperimento("duracion_s muy corta (>= 60 s)")
    if not 0 <= e.calentamiento_s < e.duracion_s:
        raise ErrorExperimento("calentamiento_s fuera de rango")
    if not 0.0 <= e.prob_sin_ataque < 1.0:
        raise ErrorExperimento("prob_sin_ataque debe estar en [0, 1)")
    if e.ataques_por_sesion[0] < 1:
        raise ErrorExperimento("ataques_por_sesion: mínimo 1")
    if e.ataque_dur_s[0] < 5:
        raise ErrorExperimento("ataque_dur_s: mínimo 5 s")
    for nombre in ("tasa_pps", "tasa_baja_pps"):
        if getattr(e, nombre)[0] <= 0:
            raise ErrorExperimento("{} debe ser positiva".format(nombre))

    # ¿Caben los ataques sin solaparse? (decisión 2026-11-16: no solapar)
    libre = e.duracion_s - e.calentamiento_s - e.margen_final_s
    necesario = e.ataques_por_sesion[1] * (e.ataque_dur_s[0] + e.separacion_min_s)
    if necesario > libre:
        raise ErrorExperimento(
            "no caben {} ataques de >= {} s en {} s libres; baja ataques_por_sesion o "
            "ataque_dur_s".format(e.ataques_por_sesion[1], e.ataque_dur_s[0], libre))

    if not e.tipos_ataque:
        raise ErrorExperimento("tipos_ataque vacío")
    _conocidos(e.tipos_ataque, catalogo.ATAQUES, "tipos de ataque")
    if len(set(e.tipos_ataque)) != len(e.tipos_ataque):
        raise ErrorExperimento("tipos_ataque repetidos")

    leg = e.legitimo
    if not leg.tipos:
        raise ErrorExperimento("legitimo.tipos vacío")
    _conocidos(leg.tipos, catalogo.LEGITIMOS, "tipos legítimos")
    if "flash_crowd" in leg.tipos:
        raise ErrorExperimento("flash_crowd no va en legitimo.tipos: se configura en "
                               "legitimo.flash_crowd")
    if not 0.0 <= leg.fc_prob_por_sesion <= 1.0:
        raise ErrorExperimento("flash_crowd.prob_por_sesion debe estar en [0, 1]")
    if leg.fc_clientes[0] < 2:
        raise ErrorExperimento("flash_crowd.clientes: mínimo 2")
    if leg.encendido_s[0] <= 0 or leg.http_intervalo_s[0] <= 0 or leg.ping_intervalo_s[0] <= 0 \
            or leg.fc_intervalo_s[0] <= 0 or leg.iperf_mbps[0] <= 0:
        raise ErrorExperimento("tasas, intervalos y encendido_s deben ser positivos")

    if not e.lotes:
        raise ErrorExperimento("no hay lotes")
    semillas = [l.semilla for l in e.lotes.values()]
    if len(set(semillas)) != len(semillas):
        raise ErrorExperimento("cada lote debe tener su propia semilla")
    roles = [l.rol for l in e.lotes.values()]
    for l in e.lotes.values():
        if l.rol not in ROLES_LOTE:
            raise ErrorExperimento("lote {}: rol '{}' no es {}".format(l.nombre, l.rol, ROLES_LOTE))
        if l.n_sesiones < 1:
            raise ErrorExperimento("lote {}: n_sesiones >= 1".format(l.nombre))
        if l.min_sesiones_por_tipo < 0:
            raise ErrorExperimento("lote {}: min_sesiones_por_tipo >= 0".format(l.nombre))
        if l.defensa not in (None, "observar", "bloquear"):
            raise ErrorExperimento("lote {}: defensa debe ser observar o bloquear".format(l.nombre))
    if roles.count("prueba") > 1 or roles.count("entrenamiento") > 1:
        raise ErrorExperimento("como mucho un lote de entrenamiento y uno de prueba")


def _conocidos(pedidos, catalogo_dict, que):
    desconocidos = sorted(set(pedidos) - set(catalogo_dict))
    if desconocidos:
        raise ErrorExperimento("{} desconocidos: {}; permitidos: {}".format(
            que, desconocidos, sorted(catalogo_dict)))
