import unittest

from pgucc.nucleo import catalogo as C


class TestAtaques(unittest.TestCase):
    # Comandos fijados contra proyecto-grado (verificados 28/28 el 2026-11-16).
    ESPERADOS = {
        "syn_flood": "hping3 -S -p 80 -i u333 10.1.1.7",
        "ack_flood": "hping3 -A -p 80 -i u333 10.1.1.7",
        "synack_flood": "hping3 -S -A -p 80 -i u333 10.1.1.7",
        "udp_flood": "hping3 --udp -p 80 -i u333 10.1.1.7",
        "icmp_flood": "hping3 --icmp -i u333 10.1.1.7",
        "syn_flood_spoofed": "hping3 -S --rand-source -p 80 -i u333 10.1.1.7",
        "syn_low_rate": "hping3 -S -p 80 -i u333 10.1.1.7",
    }

    def test_comandos_identicos_a_proyecto_grado(self):
        for t, esperado in self.ESPERADOS.items():
            self.assertEqual(C.comando_ataque(t, "10.1.1.7", 3000), esperado)

    def test_intervalo_desde_tasa(self):
        self.assertIn("-i u20000", C.comando_ataque("syn_low_rate", "10.1.1.1", 50))
        with self.assertRaises(ValueError):
            C.comando_ataque("syn_flood", "10.1.1.1", 0)

    def test_desconocido(self):
        with self.assertRaises(KeyError):
            C.comando_ataque("nuke", "10.1.1.1", 10)

    def test_vistas(self):
        self.assertEqual({C.vista(t) for t in C.ATAQUES}, set(C.VISTAS))
        self.assertTrue(C.es_spoofed("syn_flood_spoofed"))
        self.assertTrue(C.es_baja_tasa("syn_low_rate"))


class TestLegitimo(unittest.TestCase):
    def test_parametros_en_el_comando(self):
        self.assertIn("-b 4.5M", C.comando_cliente("iperf_tcp", "10.1.1.3", 5201, {"mbps": 4.5}, 30))
        self.assertIn("-u -b 2.0M", C.comando_cliente("iperf_udp", "10.1.1.3", 5202, {"mbps": 2.0}, 30))
        self.assertIn("sleep 0.7", C.comando_cliente("http", "10.1.1.3", 80, {"intervalo_s": 0.7}, 30))
        self.assertEqual(C.comando_cliente("ping", "10.1.1.3", None, {"intervalo_s": 0.4}, 30),
                         "ping -i 0.4 10.1.1.3")

    def test_flash_crowd_es_http(self):
        cmd = C.comando_cliente("flash_crowd", "10.1.1.3", 80, {"intervalo_s": 0.05}, 10)
        self.assertIn("curl", cmd)
        self.assertEqual(C.LEGITIMOS["flash_crowd"]["servidor"], "http")

    def test_iperf_siempre_con_tope(self):
        for t in ("iperf_tcp", "iperf_udp"):
            self.assertIn(" -b ", C.comando_cliente(t, "10.1.1.3", 5201, {"mbps": 10}, 5))

    def test_servidores(self):
        self.assertEqual(C.comando_servidor("iperf", 5203), "iperf3 -s -p 5203")
        self.assertEqual(C.comando_servidor("http", 80), "python3 -m http.server 80")
