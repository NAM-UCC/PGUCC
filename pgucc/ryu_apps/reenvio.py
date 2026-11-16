"""
Reenvío spine-leaf (app Ryu). Basado en dc_switch_1.py del lab original
(MIT, Maen Artimy); los cambios son de estructura, no de comportamiento:

- La topología sale de `pgucc.nucleo.topologia` (la misma que usa Mininet) en
  vez de un parser propio, y se guarda en la instancia en vez de un global.
- El log por paquete pasa a DEBUG (en INFO inundaba el log durante un flood).

Comportamiento: los leaf mandan al controlador lo que no conocen; el
controlador aprende MAC -> (dpid, puerto), instala reglas por (in_port, src,
dst) con idle_timeout y elige spine con (dpid_origen + dpid_destino) % n_spines.

Uso (contenedor controller):
    ryu-manager pgucc.ryu_apps.reenvio
Variable de entorno: PGUCC_TOPOLOGIA (ruta del YAML).
"""

import os

from ryu.app.ofctl.api import get_datapath
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types, ethernet, packet
from ryu.ofproto import ofproto_v1_3

from pgucc.adaptadores import yaml_archivo
from pgucc.ryu_apps.base_switch import BaseSwitch

TABLE0 = 0
MIN_PRIORITY = 0
LOW_PRIORITY = 100
IDLE_TIME = 30          # 0 = reglas permanentes

TOPOLOGIA_POR_DEFECTO = "red/topologia_12.yaml"


class Reenvio(BaseSwitch):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        ruta = os.environ.get("PGUCC_TOPOLOGIA", TOPOLOGIA_POR_DEFECTO)
        self.topo = yaml_archivo.cargar_topologia(ruta)
        self.mac_table = {}
        self.ignore = [ether_types.ETH_TYPE_LLDP, ether_types.ETH_TYPE_IPV6]
        self.logger.info("Reenvío con %s: spines=%s leaves=%s hosts=%d", ruta,
                         self.topo.spines, self.topo.leaves, len(self.topo.hosts))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, event):
        datapath = event.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        msgs = [self.del_flow(datapath)]
        match = parser.OFPMatch()
        if datapath.id in self.topo.leaves:
            # table-miss de los leaf: al controlador
            actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                              ofproto.OFPCML_NO_BUFFER)]
            inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        else:
            inst = []           # table-miss de los spine: descartar
        msgs += [self.add_flow(datapath, TABLE0, MIN_PRIORITY, match, inst)]
        self.send_messages(datapath, msgs)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, event):
        datapath = event.msg.datapath
        ofproto = datapath.ofproto
        in_port = event.msg.match["in_port"]

        pkt = packet.Packet(event.msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth.ethertype in self.ignore:
            return
        dst, src = eth.dst, eth.src
        self.logger.debug("Packet from %i %s %s %i", datapath.id, src, dst, in_port)

        self.update_mac_table(src, in_port, datapath.id)
        dst_host = self.mac_table.get(dst)

        if not dst_host:
            self._inundar(datapath, event.msg.data, in_port)
            return

        out_port = dst_host["port"]
        if dst_host["dpid"] == datapath.id:
            # mismo leaf
            msgs = self.forward_packet(datapath, event.msg.data, in_port, out_port)
            msgs += self.create_match_entry(datapath, TABLE0, LOW_PRIORITY, src, dst,
                                            in_port, out_port, IDLE_TIME)
            self.send_messages(datapath, msgs)
            return

        # leaves distintos: reglas en leaf origen, spine y leaf destino.
        # El spine depende solo del par, así ida y vuelta usan el mismo.
        spines = self.topo.spines
        spine_id = spines[(datapath.id + dst_host["dpid"]) % len(spines)]

        upstream_port = self.topo.puerto_hacia(datapath.id, spine_id)
        self.send_messages(datapath, self.create_match_entry(
            datapath, TABLE0, LOW_PRIORITY, src, dst, in_port, upstream_port, IDLE_TIME))

        spine_dp = get_datapath(self, spine_id)
        dst_dp = get_datapath(self, dst_host["dpid"])
        self.send_messages(spine_dp, self.create_match_entry(
            spine_dp, TABLE0, LOW_PRIORITY, src, dst,
            self.topo.puerto_hacia(spine_id, datapath.id),
            self.topo.puerto_hacia(spine_id, dst_dp.id), IDLE_TIME))

        msgs = self.forward_packet(dst_dp, event.msg.data, ofproto.OFPP_CONTROLLER, out_port)
        msgs += self.create_match_entry(dst_dp, TABLE0, LOW_PRIORITY, src, dst,
                                        self.topo.puerto_hacia(dst_dp.id, spine_id),
                                        out_port, IDLE_TIME)
        self.send_messages(dst_dp, msgs)

    def _inundar(self, datapath, data, in_port):
        """Destino desconocido: se inunda por todos los leaf."""
        ofproto = datapath.ofproto
        for leaf in self.topo.leaves:
            puerto = in_port if datapath.id == leaf else ofproto.OFPP_CONTROLLER
            dpath = get_datapath(self, leaf)
            self.send_messages(dpath, self.forward_packet(dpath, data, puerto,
                                                          ofproto.OFPP_ALL))

    def update_mac_table(self, src, port, dpid):
        src_host = self.mac_table.get(src, {})
        src_host["port"] = port
        src_host["dpid"] = dpid
        self.mac_table[src] = src_host
        return src_host

    def create_match_entry(self, datapath, table, priority, src, dst, in_port,
                           out_port, i_time):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
        actions = [parser.OFPActionOutput(out_port)]
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        return [self.add_flow(datapath, table, priority, match, inst, i_time=i_time)]
