"""
Modo escenario (Parte 3, demo): un archivo YAML dice EXACTAMENTE qué pasa,
quién, contra quién y cuándo. Se convierte en un Plan normal, así que corre con
la misma maquinaria que las sesiones automáticas (etiquetas, captura,
validación, defensor). El mismo archivo da siempre el mismo plan.

    nombre: demo_syn
    descripcion: un SYN flood de 3 equipos contra un servidor web
    duracion_s: 120
    defensa: bloquear                 # bloquear | observar | ninguna
    servidores_protegidos: [h10]      # opcional; por defecto, todos los destinos
    legitimo:
      - {tipo: http, desde: h1, hacia: h10, inicio: 0, fin: 120, intervalo_s: 0.5}
      - {tipo: flash_crowd, desde: [h1, h2, h5], hacia: h10, inicio: 40, fin: 55, intervalo_s: 0.1}
    ataques:
      - {tipo: syn_flood, desde: [h3, h4], hacia: h10, inicio: 30, fin: 80, tasa_pps: 1500}

Las sesiones de escenario llevan `origen: escenario` y nunca entran a un dataset.
"""

import math
from typing import Dict

from pgucc.nucleo import catalogo
from pgucc.nucleo.plan import ATAQUE, FLASH_CROWD, NORMAL, Evento, Plan, Servidor
from pgucc.nucleo.topologia import Topologia

DEFENSAS = ("bloquear", "observar", "ninguna")
MARGEN_CLIENTE_S = 2
PARAMS = {"http": {"intervalo_s": 0.5}, "ping": {"intervalo_s": 0.5}, "iperf_tcp": {"mbps": 5.0},
          "iperf_udp": {"mbps": 5.0}, "flash_crowd": {"intervalo_s": 0.1}}


class ErrorEscenario(ValueError):
    pass


def _lista(x):
    return [x] if isinstance(x, str) else list(x or [])


def _orden(h):
    return int(h.lstrip("h")) if h.lstrip("h").isdigit() else 0


def desde_dict(d: dict, topo: Topologia) -> Dict:
    """Devuelve {"plan": Plan, "defensa": str|None, "protegidos": [...], "descripcion": str}."""
    if not isinstance(d, dict):
        raise ErrorEscenario("el escenario debe ser un mapa")
    sobran = set(d) - {"nombre", "descripcion", "duracion_s", "defensa", "servidores_protegidos",
                       "legitimo", "ataques"}
    if sobran:
        raise ErrorEscenario("claves desconocidas: {}".format(sorted(sobran)))
    nombre = d.get("nombre")
    if not isinstance(nombre, str) or not nombre or "/" in nombre:
        raise ErrorEscenario("nombre debe ser un texto simple")
    dur = d.get("duracion_s")
    if not isinstance(dur, int) or not 20 <= dur <= 900:
        raise ErrorEscenario("duracion_s debe ser un entero entre 20 y 900")
    defensa = d.get("defensa", "bloquear")
    if defensa not in DEFENSAS:
        raise ErrorEscenario("defensa debe ser una de {}".format(DEFENSAS))
    ip = {h.nombre: h.ip for h in topo.hosts}

    def host(h, que):
        if h not in ip:
            raise ErrorEscenario("{}: el host {!r} no existe (hay {})".format(que, h, ", ".join(sorted(ip, key=_orden))))
        return h

    def tiempos(x, que):
        ini, fin = x.get("inicio"), x.get("fin")
        if not isinstance(ini, (int, float)) or not isinstance(fin, (int, float)) or not 0 <= ini < fin <= dur:
            raise ErrorEscenario("{}: hace falta 0 <= inicio < fin <= duracion_s".format(que))
        return float(ini), float(fin)

    eventos, servidores = [], set()
    roles = {h: "idle" for h in ip}
    for i, a in enumerate(d.get("ataques") or []):
        que = "ataque {}".format(i + 1)
        tipo = a.get("tipo")
        if tipo not in catalogo.ATAQUES:
            raise ErrorEscenario("{}: tipo {!r} no es uno de {}".format(que, tipo, sorted(catalogo.ATAQUES)))
        fuentes = sorted({host(h, que) for h in _lista(a.get("desde"))}, key=_orden)
        victima = host(a.get("hacia"), que)
        if not fuentes or victima in fuentes:
            raise ErrorEscenario("{}: hace falta al menos un atacante distinto de la víctima".format(que))
        rate = a.get("tasa_pps")
        if not isinstance(rate, (int, float)) or rate <= 0:
            raise ErrorEscenario("{}: tasa_pps debe ser positiva".format(que))
        ini, fin = tiempos(a, que)
        for h in fuentes:
            roles[h] = "attacker"
        roles[victima] = "victim"
        eventos.append(Evento("", ATAQUE, tuple(fuentes), (victima,), ini, fin,
                              catalogo.comando_ataque(tipo, ip[victima], float(rate)),
                              attack_type=tipo, rate_pps=float(rate), puerto=catalogo.PUERTO_HTTP))
    puerto_iperf = {}
    for i, l in enumerate(d.get("legitimo") or []):
        que = "tráfico legítimo {}".format(i + 1)
        tipo = l.get("tipo")
        if tipo not in PARAMS:
            raise ErrorEscenario("{}: tipo {!r} no es uno de {}".format(que, tipo, sorted(PARAMS)))
        fuentes = sorted({host(h, que) for h in _lista(l.get("desde"))}, key=_orden)
        destino = host(l.get("hacia"), que)
        if not fuentes or destino in fuentes:
            raise ErrorEscenario("{}: hace falta al menos un cliente distinto del destino".format(que))
        if tipo != "flash_crowd" and len(fuentes) != 1:
            raise ErrorEscenario("{}: solo flash_crowd admite varios clientes".format(que))
        ini, fin = tiempos(l, que)
        params = dict(PARAMS[tipo])
        for k in params:
            if k in l:
                params[k] = float(l[k])
        servidor = "http" if tipo == "flash_crowd" else catalogo.LEGITIMOS[tipo]["servidor"]
        puerto = None
        if servidor == "http":
            puerto = catalogo.PUERTO_HTTP
        elif servidor == "iperf":
            puerto = puerto_iperf.get(destino, catalogo.PRIMER_PUERTO_IPERF)
            puerto_iperf[destino] = puerto + 1
        if servidor:
            servidores.add((destino, servidor, puerto))
        for h in fuentes:
            if roles[h] == "idle":
                roles[h] = "legit"
        if roles[destino] == "idle":
            roles[destino] = "victim"           # los servidores tienen rol de víctima, como en el generador
        cmd = catalogo.comando_cliente(tipo, ip[destino], puerto, params,
                                       int(math.ceil(fin - ini)) + MARGEN_CLIENTE_S)
        eventos.append(Evento("", FLASH_CROWD if tipo == "flash_crowd" else NORMAL, tuple(fuentes),
                              (destino,), ini, fin, cmd, traffic_type=tipo, puerto=puerto, params=params))
    if not eventos:
        raise ErrorEscenario("el escenario no tiene ni ataques ni tráfico legítimo")
    eventos.sort(key=lambda e: (e.inicio_s, e.kind, e.sources))
    eventos = tuple(e._replace(evento_id="e{}".format(i)) for i, e in enumerate(eventos))
    lista_serv = tuple(Servidor(h, s, p, catalogo.comando_servidor(s, p))
                       for h, s, p in sorted(servidores, key=lambda x: (_orden(x[0]), x[1], x[2])))
    plan = Plan("escenario-" + nombre, "escenarios", 0, 0, dur, 0,
                not any(e.kind == ATAQUE for e in eventos), roles, lista_serv, eventos)
    destinos = sorted({e.targets[0] for e in eventos}, key=_orden)
    protegidos = sorted({host(h, "servidores_protegidos") for h in _lista(d.get("servidores_protegidos"))}
                        or set(destinos), key=_orden)
    return {"plan": plan, "defensa": None if defensa == "ninguna" else defensa,
            "protegidos": protegidos, "descripcion": d.get("descripcion", "")}
