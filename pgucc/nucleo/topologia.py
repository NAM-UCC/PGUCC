"""
Topología de la red (modelo puro, solo biblioteca estándar).

Es la única descripción de la red que usan todas las piezas: Mininet la
construye, el reenvío Ryu la usa para elegir puertos, el generador saca de aquí
los hosts y el colector los puertos de borde. Se lee de un dict (el YAML lo
carga un adaptador) y se valida al crearla, así que cualquier objeto
`Topologia` que circule es coherente.

Compatible con Python 3.8 (lo importa el controlador Ryu).
"""

import ipaddress
from typing import Dict, List, NamedTuple, Tuple

RED_LAB = ipaddress.ip_network("10.1.1.0/24")   # el tráfico nunca sale de aquí
TIPOS_SWITCH = ("spine", "leaf")


class ErrorTopologia(ValueError):
    """La descripción de la red es incoherente."""


class Switch(NamedTuple):
    nombre: str
    dpid: int
    tipo: str          # 'spine' | 'leaf'


class Enlace(NamedTuple):
    origen: str
    puerto_origen: int
    destino: str
    puerto_destino: int


class Host(NamedTuple):
    nombre: str
    ip: str
    mac: str
    ruta: str          # p. ej. 'via 10.1.1.100'
    switch: str
    puerto: int

    @property
    def iface(self) -> str:
        """Interfaz del switch a la que se conecta (la que se graba)."""
        return "{}-eth{}".format(self.switch, self.puerto)


class Topologia:
    """Red validada. Inmutable en la práctica (tuplas)."""

    def __init__(self, switches: List[Switch], enlaces: List[Enlace], hosts: List[Host]):
        self.switches = tuple(switches)
        self.enlaces = tuple(enlaces)
        self.hosts = tuple(hosts)
        self._validar()
        self._por_nombre = {s.nombre: s for s in self.switches}
        self._puertos = {}            # (dpid_a, dpid_b) -> puerto de a hacia b
        for e in self.enlaces:
            a, b = self._por_nombre[e.origen].dpid, self._por_nombre[e.destino].dpid
            self._puertos[(a, b)] = e.puerto_origen
            self._puertos[(b, a)] = e.puerto_destino

    # --- consultas -----------------------------------------------------------

    @property
    def spines(self) -> List[int]:
        return [s.dpid for s in self.switches if s.tipo == "spine"]

    @property
    def leaves(self) -> List[int]:
        return [s.dpid for s in self.switches if s.tipo == "leaf"]

    def dpid(self, nombre_switch: str) -> int:
        return self._por_nombre[nombre_switch].dpid

    def puerto_hacia(self, dpid_origen: int, dpid_destino: int) -> int:
        """Puerto de `dpid_origen` que va directo a `dpid_destino`."""
        try:
            return self._puertos[(dpid_origen, dpid_destino)]
        except KeyError:
            raise ErrorTopologia("no hay enlace {} -> {}".format(dpid_origen, dpid_destino))

    def host(self, nombre: str) -> Host:
        for h in self.hosts:
            if h.nombre == nombre:
                return h
        raise KeyError(nombre)

    def bordes(self) -> Dict[Tuple[int, int], Host]:
        """{(dpid, puerto): host} de los puertos de borde."""
        return {(self.dpid(h.switch), h.puerto): h for h in self.hosts}

    # --- validación ----------------------------------------------------------

    def _validar(self):
        nombres = [s.nombre for s in self.switches]
        _sin_repetidos(nombres, "nombre de switch")
        _sin_repetidos([s.dpid for s in self.switches], "dpid")
        for s in self.switches:
            if s.tipo not in TIPOS_SWITCH:
                raise ErrorTopologia("switch {}: tipo '{}' no es spine/leaf".format(s.nombre, s.tipo))
        if not any(s.tipo == "spine" for s in self.switches):
            raise ErrorTopologia("no hay spines")
        tipo = {s.nombre: s.tipo for s in self.switches}

        ocupados = set()        # (switch, puerto)

        def ocupar(sw, puerto, quien):
            if sw not in tipo:
                raise ErrorTopologia("{}: switch '{}' no existe".format(quien, sw))
            if (sw, puerto) in ocupados:
                raise ErrorTopologia("{}: puerto {} de {} ya está en uso".format(quien, puerto, sw))
            ocupados.add((sw, puerto))

        for e in self.enlaces:
            quien = "enlace {}-{}".format(e.origen, e.destino)
            ocupar(e.origen, e.puerto_origen, quien)
            ocupar(e.destino, e.puerto_destino, quien)
            if tipo[e.origen] == tipo[e.destino]:
                raise ErrorTopologia("{}: en spine-leaf solo se une spine con leaf".format(quien))

        _sin_repetidos([h.nombre for h in self.hosts], "nombre de host")
        _sin_repetidos([h.ip for h in self.hosts], "IP")
        _sin_repetidos([h.mac.lower() for h in self.hosts], "MAC")
        for h in self.hosts:
            if ipaddress.ip_address(h.ip) not in RED_LAB:
                raise ErrorTopologia("host {}: {} fuera de {}".format(h.nombre, h.ip, RED_LAB))
            ocupar(h.switch, h.puerto, "host " + h.nombre)
            if tipo[h.switch] != "leaf":
                raise ErrorTopologia("host {}: debe colgar de un leaf".format(h.nombre))


def _sin_repetidos(valores, que):
    vistos = set()
    for v in valores:
        if v in vistos:
            raise ErrorTopologia("{} repetido: {}".format(que, v))
        vistos.add(v)


# --- (de)serialización: dict <-> Topologia ----------------------------------
# El formato del YAML es el del lab original (martimy), para no romper nada.

def desde_dict(d: dict) -> Topologia:
    try:
        switches = [Switch(s["name"], int(s["id"]), s["type"].lower()) for s in d["switches"]]
        enlaces = [Enlace(l["source"], int(l["source_port"]), l["target"], int(l["target_port"]))
                   for l in d["links"]]
        hosts = [Host(h["name"], h["ip"], h["mac"], h["default_route"], h["connected_to"],
                      int(h["port"])) for h in d["hosts"]]
    except (KeyError, TypeError) as e:
        raise ErrorTopologia("falta un campo en la topología: {}".format(e))
    return Topologia(switches, enlaces, hosts)


def a_dict(t: Topologia) -> dict:
    return {
        "switches": [{"name": s.nombre, "id": s.dpid, "type": s.tipo} for s in t.switches],
        "hosts": [{"name": h.nombre, "ip": h.ip, "mac": h.mac, "default_route": h.ruta,
                   "connected_to": h.switch, "port": h.puerto} for h in t.hosts],
        "links": [{"source": e.origen, "source_port": e.puerto_origen,
                   "target": e.destino, "target_port": e.puerto_destino} for e in t.enlaces],
    }


# --- fábrica spine-leaf ------------------------------------------------------

def spine_leaf(n_spines: int = 2, n_leaves: int = 3, hosts_por_leaf: int = 4) -> Topologia:
    """Spine-leaf completa con la numeración del lab:
    spines s11.., leaves s21.., host k en 10.1.1.k con MAC 00:..:k.
    En cada leaf los puertos 1..n_spines van a los spines y los siguientes a hosts.
    En cada spine el puerto j va al leaf j."""
    if min(n_spines, n_leaves, hosts_por_leaf) < 1:
        raise ErrorTopologia("todos los tamaños deben ser >= 1")
    if n_leaves * hosts_por_leaf > 99:
        raise ErrorTopologia("como mucho 99 hosts (10.1.1.100 es la ruta por defecto)")
    spines = [Switch("s1{}".format(i + 1), 11 + i, "spine") for i in range(n_spines)]
    leaves = [Switch("s2{}".format(j + 1), 21 + j, "leaf") for j in range(n_leaves)]
    enlaces = [Enlace(sp.nombre, j + 1, lf.nombre, i + 1)
               for j, lf in enumerate(leaves) for i, sp in enumerate(spines)]
    hosts = []
    k = 0
    for lf in leaves:
        for p in range(hosts_por_leaf):
            k += 1
            hosts.append(Host("h{}".format(k), "10.1.1.{}".format(k),
                              "00:00:00:00:00:{:02x}".format(k), "via 10.1.1.100",
                              lf.nombre, n_spines + 1 + p))
    return Topologia(spines + leaves, enlaces, hosts)
