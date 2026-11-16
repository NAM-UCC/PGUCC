"""
Plan de las sesiones de un lote: determinista por semilla y puro (no toca red).
Mismo experimento + misma topología + mismo lote => mismos planes.

Viene de proyecto-grado/generador/plan.py. Cambios del 2026-11-16:
- Tipos de ataque repartidos a nivel de LOTE con cobertura garantizada: cada
  tipo aparece en >= `min_sesiones_por_tipo` sesiones distintas o el plan falla.
- 2–3 ataques por sesión, sin solaparse (franjas consecutivas).
- Tráfico legítimo intermitente (encendido/apagado) y con tasa sorteada.
- Flash crowd real: varios clientes HTTP en ráfaga contra el mismo servidor.
- Semilla de cada sesión derivada de (semilla del lote, índice) con sha256,
  así dos lotes no pueden producir la misma sesión por choque de semillas.
- Objetos tipados (NamedTuple) en vez de dicts sueltos.
"""

import hashlib
import math
import random
from typing import Dict, List, NamedTuple, Optional, Tuple

from pgucc.nucleo import catalogo
from pgucc.nucleo.experimento import ErrorExperimento, Experimento, Lote
from pgucc.nucleo.topologia import Topologia

# Los clientes con duración propia (iperf -t) duran un poco MÁS que el evento,
# para que siempre los detenga el ejecutor a su hora; si terminaran solos antes,
# la etiqueta diría `proceso_murio` sin que nada haya fallado.
MARGEN_CLIENTE_S = 2

ATAQUE = "attack"
NORMAL = "normal"
FLASH_CROWD = "flash_crowd"


class Evento(NamedTuple):
    evento_id: str
    kind: str                         # attack | normal | flash_crowd
    sources: Tuple[str, ...]          # hosts que ejecutan `cmd`
    targets: Tuple[str, ...]
    inicio_s: float                   # desde el inicio de la sesión
    fin_s: float
    cmd: str
    attack_type: Optional[str] = None
    traffic_type: Optional[str] = None
    rate_pps: Optional[float] = None  # metadato, nunca feature
    puerto: Optional[int] = None
    params: Optional[Dict[str, float]] = None


class Servidor(NamedTuple):
    host: str
    servidor: str                     # http | iperf
    puerto: int
    cmd: str


class Plan(NamedTuple):
    plan_id: str                      # <lote>-<idx>
    lote: str
    idx: int
    semilla_sesion: int
    duracion_s: int
    calentamiento_s: int
    sin_ataque: bool
    roles: Dict[str, str]
    servidores: Tuple[Servidor, ...]
    eventos: Tuple[Evento, ...]

    def ataques(self) -> List[Evento]:
        return [e for e in self.eventos if e.kind == ATAQUE]

    def a_dict(self) -> dict:
        d = self._asdict()
        d["servidores"] = [s._asdict() for s in self.servidores]
        d["eventos"] = [_evento_a_dict(e) for e in self.eventos]
        return d


def _evento_a_dict(e: Evento) -> dict:
    d = e._asdict()
    d["sources"], d["targets"] = list(e.sources), list(e.targets)
    return d


def plan_desde_dict(d: dict) -> Plan:
    return Plan(
        plan_id=d["plan_id"], lote=d["lote"], idx=d["idx"], semilla_sesion=d["semilla_sesion"],
        duracion_s=d["duracion_s"], calentamiento_s=d["calentamiento_s"],
        sin_ataque=d["sin_ataque"], roles=dict(d["roles"]),
        servidores=tuple(Servidor(**s) for s in d["servidores"]),
        eventos=tuple(Evento(**dict(e, sources=tuple(e["sources"]), targets=tuple(e["targets"])))
                      for e in d["eventos"]),
    )


# --- semillas ------------------------------------------------------------------

def semilla_sesion(semilla_lote: int, idx: int) -> int:
    h = hashlib.sha256("pgucc:{}:{}".format(semilla_lote, idx).encode()).hexdigest()
    return int(h[:12], 16)


# --- reparto de tipos de ataque en el lote -----------------------------------

def repartir_tipos(exp: Experimento, lote: Lote, rng: random.Random) -> List[List[str]]:
    """Lista (una por sesión) de los tipos de ataque de cada sesión; vacía si la
    sesión va sin ataque. Dentro de una sesión los tipos no se repiten, así que
    'aparece en N sesiones' = 'tiene N ataques' para cada tipo."""
    tipos = sorted(exp.tipos_ataque)
    nt = len(tipos)
    n = lote.n_sesiones
    n_sin = int(round(exp.prob_sin_ataque * n))
    if n_sin >= n:
        n_sin = n - 1
    sin = set(rng.sample(range(n), n_sin))
    con = [i for i in range(n) if i not in sin]

    lo, hi = exp.ataques_por_sesion
    hi = min(hi, nt)
    lo = min(lo, hi)
    k = {i: rng.randint(lo, hi) for i in con}
    necesario = lote.min_sesiones_por_tipo * nt
    if len(con) * hi < necesario:
        raise ErrorExperimento(
            "lote {}: {} sesiones con ataque × {} ataques no alcanzan para {} sesiones por "
            "cada uno de los {} tipos; sube n_sesiones".format(
                lote.nombre, len(con), hi, lote.min_sesiones_por_tipo, nt))
    while sum(k.values()) < necesario:
        k[rng.choice([i for i in con if k[i] < hi])] += 1

    total = sum(k.values())
    cupo = {t: total // nt for t in tipos}
    for t in rng.sample(tipos, total % nt):
        cupo[t] += 1

    por_sesion = [[] for _ in range(n)]
    for i in con:
        # los de mayor cupo restante primero (empate al azar): reparto parejo y
        # sin repetir tipo dentro de la sesión
        elegidos = sorted(tipos, key=lambda t: (-cupo[t], rng.random()))[:k[i]]
        for t in elegidos:
            cupo[t] -= 1
        rng.shuffle(elegidos)
        por_sesion[i] = elegidos
    return por_sesion


def cobertura(planes: List[Plan]) -> Dict[str, int]:
    """{attack_type: nº de sesiones en las que aparece}."""
    c = {}
    for p in planes:
        for t in {e.attack_type for e in p.ataques()}:
            c[t] = c.get(t, 0) + 1
    return c


# --- roles -------------------------------------------------------------------

def asignar_roles(nombres: List[str], rng: random.Random, min_legit: int = 1) -> Dict[str, str]:
    """victim / attacker / legit / idle. Rota entre sesiones con la semilla."""
    nombres = list(nombres)
    rng.shuffle(nombres)
    n = len(nombres)
    n_vic = 1 if n < 8 else rng.choice([1, 2])
    n_att = rng.randint(2, min(5, max(2, (n - n_vic) // 2)))
    resto = n - n_vic - n_att
    if resto < 1:
        raise ErrorExperimento("muy pocos hosts ({}) para repartir roles".format(n))
    n_leg = rng.randint(min(resto, max(1, min_legit)), resto)
    roles = {}
    for i, h in enumerate(nombres):
        if i < n_vic:
            roles[h] = "victim"
        elif i < n_vic + n_att:
            roles[h] = "attacker"
        elif i < n_vic + n_att + n_leg:
            roles[h] = "legit"
        else:
            roles[h] = "idle"
    return dict(sorted(roles.items(), key=lambda kv: _orden_host(kv[0])))


def _orden_host(nombre):
    return (len(nombre), nombre)


def _de_rol(roles, rol):
    return sorted((h for h, r in roles.items() if r == rol), key=_orden_host)


# --- plan de una sesión -------------------------------------------------------

def plan_sesion(exp: Experimento, topo: Topologia, lote: Lote, idx: int,
                tipos_sesion: List[str]) -> Plan:
    semilla = semilla_sesion(lote.semilla, idx)
    rng = random.Random(semilla)
    leg = exp.legitimo
    dur = exp.duracion_s

    hay_fc = rng.random() < leg.fc_prob_por_sesion
    roles = asignar_roles([h.nombre for h in topo.hosts], rng,
                          min_legit=int(leg.fc_clientes[0]) if hay_fc else 1)
    victimas = _de_rol(roles, "victim")
    atacantes = _de_rol(roles, "attacker")
    legitimos = _de_rol(roles, "legit")
    ip = {h.nombre: h.ip for h in topo.hosts}

    eventos = []
    servidores = set()                 # (host, servidor, puerto)
    puerto_iperf = {}

    # --- tráfico legítimo de fondo, intermitente ---
    for h in legitimos:
        tipo = rng.choice(sorted(leg.tipos))
        destino = rng.choice(victimas)
        servidor = catalogo.LEGITIMOS[tipo]["servidor"]
        puerto = None
        if servidor == "http":
            puerto = catalogo.PUERTO_HTTP
        elif servidor == "iperf":
            puerto = puerto_iperf.get(destino, catalogo.PRIMER_PUERTO_IPERF)
            puerto_iperf[destino] = puerto + 1
        if servidor:
            servidores.add((destino, servidor, puerto))
        params = _params_legitimo(tipo, leg, rng)
        t = round(rng.uniform(0, leg.apagado_s[1]), 2)
        while t < dur - 1:
            fin = round(min(dur, t + rng.uniform(*leg.encendido_s)), 2)
            cmd = catalogo.comando_cliente(tipo, ip[destino], puerto, params,
                                           _dur_cliente(fin - t))
            eventos.append(Evento("", NORMAL, (h,), (destino,), t, fin, cmd,
                                  traffic_type=tipo, puerto=puerto, params=params))
            t = round(fin + rng.uniform(*leg.apagado_s), 2)

    # --- flash crowd: varios clientes HTTP a la vez contra un servidor ---
    if hay_fc and len(legitimos) >= 2:
        lo = min(int(leg.fc_clientes[0]), len(legitimos))
        hi = min(int(leg.fc_clientes[1]), len(legitimos))
        clientes = tuple(sorted(rng.sample(legitimos, rng.randint(lo, hi)), key=_orden_host))
        destino = rng.choice(victimas)
        d = rng.uniform(*leg.fc_dur_s)
        inicio = round(rng.uniform(exp.calentamiento_s, dur - exp.margen_final_s - d), 2)
        fin = round(inicio + d, 2)
        params = {"intervalo_s": round(rng.uniform(*leg.fc_intervalo_s), 3)}
        servidores.add((destino, "http", catalogo.PUERTO_HTTP))
        cmd = catalogo.comando_cliente("flash_crowd", ip[destino], catalogo.PUERTO_HTTP,
                                       params, _dur_cliente(d))
        eventos.append(Evento("", FLASH_CROWD, clientes, (destino,), inicio, fin, cmd,
                              traffic_type="flash_crowd", puerto=catalogo.PUERTO_HTTP,
                              params=params))

    # --- ataques: uno por franja, sin solaparse ---
    if tipos_sesion:
        libre = dur - exp.calentamiento_s - exp.margen_final_s
        franja = libre / len(tipos_sesion)
        sep = exp.separacion_min_s
        dmin, dmax = exp.ataque_dur_s
        for j, atype in enumerate(tipos_sesion):
            d = rng.uniform(dmin, min(dmax, franja - sep))
            base = exp.calentamiento_s + j * franja
            inicio = round(base + rng.uniform(0, franja - sep - d), 2)
            fin = round(inicio + d, 2)
            victima = rng.choice(victimas)
            fuentes = tuple(sorted(rng.sample(atacantes, rng.randint(1, len(atacantes))),
                                   key=_orden_host))
            lo, hi = exp.tasa_baja_pps if catalogo.es_baja_tasa(atype) else exp.tasa_pps
            rate = round(rng.uniform(lo, hi), 1)
            eventos.append(Evento("", ATAQUE, fuentes, (victima,), inicio, fin,
                                  catalogo.comando_ataque(atype, ip[victima], rate),
                                  attack_type=atype, rate_pps=rate,
                                  puerto=catalogo.PUERTO_HTTP))

    eventos.sort(key=lambda e: (e.inicio_s, e.kind, e.sources))
    eventos = tuple(e._replace(evento_id="e{}".format(i)) for i, e in enumerate(eventos))
    lista_serv = tuple(Servidor(h, s, p, catalogo.comando_servidor(s, p))
                       for h, s, p in sorted(servidores, key=lambda x: (_orden_host(x[0]), x[1], x[2])))
    return Plan("{}-{:03d}".format(lote.nombre, idx), lote.nombre, idx, semilla, dur,
                exp.calentamiento_s, not tipos_sesion, roles, lista_serv, eventos)


def _dur_cliente(s):
    return int(math.ceil(s)) + MARGEN_CLIENTE_S


def _params_legitimo(tipo, leg, rng):
    if tipo == "http":
        return {"intervalo_s": round(rng.uniform(*leg.http_intervalo_s), 2)}
    if tipo in ("iperf_tcp", "iperf_udp"):
        return {"mbps": round(rng.uniform(*leg.iperf_mbps), 1)}
    if tipo == "ping":
        return {"intervalo_s": round(rng.uniform(*leg.ping_intervalo_s), 2)}
    raise KeyError(tipo)


# --- plan de un lote ----------------------------------------------------------

def plan_lote(exp: Experimento, topo: Topologia, nombre_lote: str) -> List[Plan]:
    """Planes de todas las sesiones del lote. Falla si la cobertura de tipos no
    llega al mínimo pedido."""
    lote = exp.lotes[nombre_lote]
    rng = random.Random(lote.semilla)
    tipos = repartir_tipos(exp, lote, rng)
    planes = [plan_sesion(exp, topo, lote, i, tipos[i]) for i in range(lote.n_sesiones)]
    cob = cobertura(planes)
    faltan = {t: cob.get(t, 0) for t in exp.tipos_ataque
              if cob.get(t, 0) < lote.min_sesiones_por_tipo}
    if faltan:          # no debería pasar: repartir_tipos lo garantiza
        raise ErrorExperimento("lote {}: cobertura insuficiente {}".format(nombre_lote, faltan))
    return planes


def recortar(p: Plan, duracion_s: int) -> Plan:
    """Versión corta de un plan para pruebas de humo: quita lo que empieza
    después de `duracion_s` y corta lo demás. Lleva otro plan_id (y por eso
    otra huella): nunca se confunde con la sesión completa."""
    eventos = tuple(e._replace(fin_s=min(e.fin_s, float(duracion_s)))
                    for e in p.eventos if e.inicio_s < duracion_s - 1)
    return p._replace(plan_id="{}-recortado{}".format(p.plan_id, duracion_s),
                      duracion_s=int(duracion_s), eventos=eventos,
                      sin_ataque=not any(e.kind == ATAQUE for e in eventos))
