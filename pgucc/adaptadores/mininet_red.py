"""
Adaptador `Red` sobre Mininet + Open vSwitch (corre en el contenedor mininet).

Construye la red a partir de una `Topologia` ya validada. Basado en
`mn_spineleaf_topo.py` del lab original (MIT, Maen Artimy).
"""

import os

from mininet.clean import cleanup
from mininet.link import TCLink
from mininet.log import info
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

ESPERA_CONEXION_S = 30


class RedMininet:
    def __init__(self, topo, controlador_ip, controlador_puerto=6633):
        self.topo = topo
        self.controlador_ip = controlador_ip
        self.controlador_puerto = controlador_puerto
        self._net = None

    def iniciar(self):
        _asegurar_shell()
        # Si una corrida anterior murió sin cerrar, quedan switches e interfaces
        # viejas que rompen la nueva red: se limpian antes de empezar.
        cleanup()
        net = Mininet(controller=RemoteController, link=TCLink, switch=OVSSwitch,
                      build=False)
        c0 = net.addController("ctrl", controller=RemoteController,
                               ip=self.controlador_ip, port=self.controlador_puerto)
        switches = {s.nombre: net.addSwitch(s.nombre, dpid="{:016x}".format(s.dpid))
                    for s in self.topo.switches}
        for e in self.topo.enlaces:
            net.addLink(switches[e.origen], switches[e.destino],
                        port1=e.puerto_origen, port2=e.puerto_destino)
        for h in self.topo.hosts:
            nodo = net.addHost(h.nombre, ip=h.ip + "/24", mac=h.mac, defaultRoute=h.ruta)
            net.addLink(nodo, switches[h.switch], port2=h.puerto)
        info("*** Arrancando red\n")
        net.build()
        c0.start()
        for sw in switches.values():
            sw.start([c0])
        self._net = net
        if not net.waitConnected(timeout=ESPERA_CONEXION_S):
            self.detener()
            raise RuntimeError("los switches no se conectaron al controlador {}:{} en {} s"
                               .format(self.controlador_ip, self.controlador_puerto,
                                       ESPERA_CONEXION_S))

    def detener(self):
        if self._net is not None:
            net, self._net = self._net, None
            net.stop()

    def nodo(self, nombre):
        return self._net.get(nombre)

    def pingall(self):
        return self._net.pingAll()

    def cli(self):
        from mininet.cli import CLI
        CLI(self._net)

    def __enter__(self):
        self.iniciar()
        return self

    def __exit__(self, *exc):
        self.detener()


def _asegurar_shell():
    # Mininet lanza procesos con popen(shell=True), que usa $SHELL; en el
    # contenedor no existe y fallaba (bug encontrado en proyecto-grado).
    os.environ.setdefault("SHELL", "/bin/bash")
