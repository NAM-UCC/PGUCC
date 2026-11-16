"""Validación contra pcap (1.5): decodificación, intervalos, reglas de rechazo,
y los casos de uso maestro/validar con dobles (sin Docker ni dpkt)."""

import struct
import unittest

from pgucc.casos import maestro, validar
from pgucc.nucleo import validacion as V
from pgucc.nucleo.validacion import Paquete

MAC_H4 = "00:00:00:00:00:04"
IP_H4, IP_H3 = "10.1.1.4", "10.1.1.3"


def trama(src_ip, dst_ip, proto, l4, src_mac=MAC_H4):
    mac = bytes(int(x, 16) for x in src_mac.split(":"))
    eth = b"\x00" * 6 + mac + b"\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0,
                     bytes(map(int, src_ip.split("."))), bytes(map(int, dst_ip.split("."))))
    return eth + ip + l4


def tcp(dport, flags):
    return struct.pack("!HHIIBBHHH", 1234, dport, 0, 0, 0x50, flags, 512, 0, 0)


class TestDecodificar(unittest.TestCase):
    def test_tcp(self):
        for flags, clase in ((0x02, V.SYN), (0x12, V.SYNACK), (0x10, V.ACK), (0x04, V.OTRO),
                             (0x14, V.OTRO), (0x18, V.OTRO)):
            p = V.decodificar(1.0, trama(IP_H4, IP_H3, 6, tcp(80, flags)))
            self.assertEqual((p.clase, p.dport, p.src, p.dst, p.src_mac),
                             (clase, 80, IP_H4, IP_H3, MAC_H4), hex(flags))

    def test_udp_e_icmp(self):
        p = V.decodificar(1.0, trama(IP_H4, IP_H3, 17, struct.pack("!HHHH", 9, 80, 8, 0)))
        self.assertEqual((p.clase, p.dport), (V.UDP, 80))
        p = V.decodificar(1.0, trama(IP_H4, IP_H3, 1, b"\x08\x00\x00\x00"))
        self.assertEqual(p.clase, V.ICMP_ECHO)
        p = V.decodificar(1.0, trama(IP_H4, IP_H3, 1, b"\x00\x00\x00\x00"))   # echo reply
        self.assertEqual(p.clase, V.OTRO)

    def test_no_ipv4_o_truncado(self):
        arp = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28
        self.assertIsNone(V.decodificar(1.0, arp))
        self.assertIsNone(V.decodificar(1.0, b"\x00" * 20))


def linea(ts, host, label=0, at=None, ev=None, rate=None, motivo="x"):
    return {"ts": ts, "host": host, "role": "attacker" if host == "h4" else "victim",
            "label_ataque": label, "label_victim": 0, "attack_type": at,
            "traffic_type": None, "evento_id": ev, "rate_pps": rate, "motivo": motivo}


ETIQUETAS = [
    linea(100, "h4", motivo="inicio_sesion"),
    linea(110, "h4", 1, "syn_flood", "e1", 100.0, "inicio_programado"),
    linea(140, "h4", 0, motivo="fin_programado"),
    linea(150, "h4", 1, "syn_flood_spoofed", "e2", 100.0, "inicio_programado"),
    linea(160, "h4", 0, motivo="proceso_murio"),
    linea(200, "h4", motivo="fin_sesion"),
    linea(100, "h3", motivo="inicio_sesion"),
]


class TestIntervalos(unittest.TestCase):
    def test_desde_etiquetas(self):
        ivs = V.intervalos_ataque(ETIQUETAS)
        self.assertEqual([(i["evento_id"], i["inicio"], i["fin"], i["motivo_fin"]) for i in ivs],
                         [("e1", 110, 140, "fin_programado"), ("e2", 150, 160, "proceso_murio")])

    def test_sin_cierre(self):
        ivs = V.intervalos_ataque([linea(1, "h4", 1, "udp_flood", "e1", 5.0)])
        self.assertEqual(ivs[0]["motivo_fin"], "sin_cierre")


def flood(a, b, pps, clase=V.SYN, src=IP_H4, dst=IP_H3, dport=80):
    n = int((b - a) * pps)
    return [Paquete(a + i / pps, MAC_H4, src, dst, clase, dport) for i in range(n)]


SESION = {"session_id": "s", "estado": "completa", "inicio_ts": 100, "fin_ts": 200,
          "hosts": {"h3": {"ip": IP_H3, "mac": "00:00:00:00:00:03", "iface": "s21-eth5",
                           "dpid": 21, "port": 5},
                    "h4": {"ip": IP_H4, "mac": MAC_H4, "iface": "s21-eth6",
                           "dpid": 21, "port": 6}}}
PLAN = {"duracion_s": 100, "roles": {"h3": "victim", "h4": "attacker"},
        "eventos": [{"evento_id": "e1", "targets": ["h3"]}, {"evento_id": "e2", "targets": ["h3"]}]}
CAPTURA = {"estado": "ok"}


def spoofed(a, b, pps):
    return [p._replace(src="172.16.0.{}".format(i % 250)) for i, p in enumerate(flood(a, b, pps))]


class TestValidar(unittest.TestCase):
    def _v(self, enviados, sesion=SESION, captura=CAPTURA):
        return V.validar(sesion, PLAN, captura, ETIQUETAS, {"h4": enviados})

    def test_sesion_buena(self):
        v = self._v(flood(110, 140, 80) + spoofed(150, 160, 90))
        self.assertEqual(v["estado"], "ok", v["motivos"])
        e1 = v["eventos"][0]
        self.assertEqual((e1["pps_real"], e1["cobertura"], e1["ratio_real_nominal"]),
                         (80.0, 1.0, 0.8))
        self.assertEqual(v["eventos"][1]["frac_spoofed"], 1.0)
        self.assertEqual(v["residuo_por_host"], {"h4": 0})

    def test_sabotaje_sin_trafico(self):
        v = self._v(spoofed(150, 160, 90))                 # e1 etiquetado pero no envía nada
        self.assertEqual(v["estado"], "rechazada")
        self.assertIn("e1:h4:sin_trafico", v["motivos"])

    def test_trafico_de_otro_tipo_o_a_otra_victima_no_cuenta(self):
        malo = flood(110, 140, 80, clase=V.UDP) + flood(110, 140, 80, dst="10.1.1.9")
        v = self._v(malo + spoofed(150, 160, 90))
        self.assertIn("e1:h4:sin_trafico", v["motivos"])

    def test_tasa_baja(self):
        v = self._v(flood(110, 140, 20) + spoofed(150, 160, 90))     # 0,2 x nominal
        self.assertIn("e1:h4:tasa_baja", v["motivos"])

    def test_intermitente(self):
        v = self._v(flood(110, 120, 300) + spoofed(150, 160, 90))    # se trabó a los 10 s
        self.assertIn("e1:h4:trafico_intermitente", v["motivos"])

    def test_spoofed_sin_spoofing(self):
        v = self._v(flood(110, 140, 80) + flood(150, 160, 90))
        self.assertIn("e2:h4:no_spoofed", v["motivos"])

    def test_trafico_sin_etiqueta(self):
        huerfano = flood(141.5, 145, 80)                   # sigue después del fin (+1 s)
        v = self._v(flood(110, 140, 80) + spoofed(150, 160, 90) + huerfano)
        self.assertEqual(v["residuo_por_host"]["h4"], len(huerfano))
        self.assertTrue(any(m.startswith("trafico_sin_etiqueta:h4") for m in v["motivos"]))

    def test_margen_tolera_bordes(self):
        bordes = flood(140.0, 140.9, 50) + flood(109.6, 110, 20)
        v = self._v(flood(110, 140, 80) + spoofed(150, 160, 90) + bordes)
        self.assertEqual(v["estado"], "ok", v["motivos"])

    def test_estado_y_captura(self):
        v = self._v(flood(110, 140, 80) + spoofed(150, 160, 90),
                    sesion=dict(SESION, estado="anomala"), captura=None)
        self.assertEqual(v["motivos"][:2], ["estado_sesion:anomala", "sin_captura"])

    def test_intervalo_cortisimo_no_se_mide(self):
        ets = ETIQUETAS[:3] + [linea(150, "h4", 1, "syn_flood_spoofed", "e2", 100.0),
                               linea(150.4, "h4", 0, motivo="proceso_murio")]
        v = V.validar(SESION, PLAN, CAPTURA, ets, {"h4": flood(110, 140, 80)})
        self.assertEqual(v["estado"], "ok", v["motivos"])
        self.assertFalse(v["eventos"][1]["medido"])


class Almacen:
    def __init__(self, archivos):
        self.archivos = dict(archivos)
        self.escritos = {}

    def existe(self, n):
        return n in self.archivos

    def ruta(self, n):
        return n

    def leer_json(self, n):
        return self.archivos[n]

    def leer_jsonl(self, n):
        return self.archivos[n]

    def escribir_json(self, n, d):
        self.escritos[n] = d

    def escribir_csv(self, n, campos, filas):
        self.escritos[n] = (list(campos), list(filas))


class Lector:
    def __init__(self, por_ruta):
        self.por_ruta = por_ruta
        self.pedidos = []

    def enviados(self, ruta, mac):
        self.pedidos.append((ruta, mac))
        return self.por_ruta.get(ruta, [])


def stats(t0, t1):
    out = []
    for i, t in enumerate(range(t0, t1 + 1, 2)):
        for port, rx in ((5, 1), (6, 50)):
            out.append({"ts": t + 0.01, "dpid": 21, "port": port, "rx_pkts": rx * i,
                        "rx_bytes": 60 * rx * i, "tx_pkts": i, "tx_bytes": 60 * i})
    return out


class TestCasos(unittest.TestCase):
    def _alm(self, **cambios):
        a = {"sesion.json": SESION, "plan.json": PLAN, "captura.json": CAPTURA,
             "etiquetas.jsonl": ETIQUETAS, "port_stats.jsonl": stats(98, 204),
             "pcap/s21-eth6.pcap": b""}
        a.update(cambios)
        return Almacen(a)

    def test_maestro(self):
        alm = self._alm()
        r = maestro.construir_maestro(alm)
        campos, filas = alm.escritos["maestro.csv"]
        self.assertEqual((r["filas"], r["ventanas"], r["puertos"]), (100, 50, 2))
        self.assertEqual(campos[0], "session_id")
        h4 = [f for f in filas if f["host"] == "h4"]
        self.assertEqual(h4[0]["rx_pps"], 25.0)
        # e1 = [110, 140) -> ventanas 5..19 de h4
        self.assertEqual(sum(f["label_ataque"] for f in h4[:25]), 15)
        self.assertEqual(r["muestreo_malo"], 0)

    def test_maestro_sin_port_stats(self):
        alm = self._alm()
        del alm.archivos["port_stats.jsonl"]
        with self.assertRaises(ValueError):
            maestro.construir_maestro(alm)

    def test_validar_lee_solo_atacantes(self):
        alm = self._alm()
        lector = Lector({"pcap/s21-eth6.pcap": flood(110, 140, 80) + spoofed(150, 160, 90)})
        v = validar.validar_sesion(alm, lector)
        self.assertEqual(lector.pedidos, [("pcap/s21-eth6.pcap", MAC_H4)])
        self.assertEqual(v["estado"], "ok", v["motivos"])
        self.assertIs(alm.escritos["validacion.json"], v)

    def test_validar_sin_pcap(self):
        alm = self._alm()
        del alm.archivos["pcap/s21-eth6.pcap"]
        v = validar.validar_sesion(alm, Lector({}))
        self.assertEqual(v["estado"], "rechazada")
        self.assertIn("faltan_pcap:pcap/s21-eth6.pcap", v["motivos"])


if __name__ == "__main__":
    unittest.main()
