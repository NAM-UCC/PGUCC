import unittest

from pgucc.defensa.ventanas_vivo import Ventanas
from pgucc.nucleo import defensa_eval as E


def est(ts, host, ataque=0, tipo=None):
    return {"ts": ts, "host": host, "label_ataque": ataque, "attack_type": tipo, "evento_id": "e1"}


ETIQ = [est(0, "h2"), est(0, "h3"), est(0, "h9"), est(50, "h2", 1, "syn_flood"), est(100, "h2")]
ROLES = {"h2": "attacker", "h3": "legit", "h9": "victim"}


class TestEval(unittest.TestCase):
    def test_intervalos(self):
        ints = E.intervalos(ETIQ, 300)
        self.assertEqual(len(ints), 1)
        self.assertEqual((ints[0]["host"], ints[0]["inicio"], ints[0]["fin"], ints[0]["vista"]),
                         ("h2", 50.0, 100.0, "D1"))

    def test_deteccion_bloqueo_y_falsos(self):
        evs = [{"evento": "alerta", "ts": 52.0, "host": "h2", "vista": "D1"},
               {"evento": "alerta", "ts": 54.0, "host": "h2", "vista": "D1"},
               {"evento": "bloqueo", "ts": 54.0, "host": "h2", "vista": "D1", "duracion_s": 30},
               {"evento": "bloqueo", "ts": 70.0, "host": "h3", "vista": "D4", "duracion_s": 60},
               {"evento": "bloqueo", "ts": 103.0, "host": "h2", "vista": "D1", "duracion_s": 60},
               {"evento": "bloqueo", "ts": 200.0, "host": "h2", "vista": "D1", "duracion_s": 30},
               {"evento": "protegido", "ts": 60.0, "host": "h9", "vista": "D1"}]
        r = E.evaluar(evs, ETIQ, ROLES, 300)
        a = r["ataques"][0]
        self.assertEqual((a["detectado"], a["t_deteccion_s"], a["bloqueado"], a["t_bloqueo_s"]),
                         (True, 2.0, True, 4.0))
        # 103 s cae en la gracia del fin (100 + 4): no es falso. 70 (h3) y 200 (h2 en reposo) sí.
        self.assertEqual(sorted(f["rol"] for f in r["falsos_bloqueos"]), ["atacante en reposo", "legítimo"])
        self.assertTrue(r["protegidos"][0]["durante_ataque"])
        s = E.resumen([r])
        self.assertEqual(s["por_vista"]["D1"]["bloqueados"], 1)
        self.assertEqual(s["falsos_bloqueos"], {"legítimo": 1, "atacante en reposo": 1})

    def test_ya_bloqueado_por_un_bloqueo_anterior(self):
        etiq = ETIQ + [est(150, "h2", 1, "ack_flood"), est(180, "h2")]
        evs = [{"evento": "bloqueo", "ts": 54.0, "host": "h2", "vista": "D1", "protocolos": ["tcp"],
                "duracion_s": 120, "hasta": 174.0}]
        a = E.evaluar(evs, etiq, ROLES, 300)["ataques"][1]
        self.assertEqual((a["bloqueado"], a["ya_bloqueado"], a["t_bloqueo_s"]), (True, True, 0.0))
        # Un bloqueo de otro protocolo no cubre.
        evs[0]["protocolos"] = ["udp", "icmp"]
        a = E.evaluar(evs, etiq, ROLES, 300)["ataques"][1]
        self.assertFalse(a["bloqueado"])

    def test_ataque_no_detectado(self):
        a = E.evaluar([], ETIQ, ROLES, 300)["ataques"][0]
        self.assertEqual((a["detectado"], a["bloqueado"], a["t_deteccion_s"]), (False, False, None))


def muestra(ts, rx, port=1):
    return {"ts": ts, "dpid": 21, "port": port, "host": "h1", "rx_pkts": rx, "rx_bytes": 60 * rx,
            "tx_pkts": rx // 2, "tx_bytes": 60 * (rx // 2)}


class TestVentanasVivo(unittest.TestCase):
    def test_deltas_y_features(self):
        v = Ventanas()
        self.assertIsNone(v.alimentar(muestra(0.0, 0)))
        host, ts, f = v.alimentar(muestra(2.0, 200))
        self.assertEqual((host, ts), ("h1", 2.0))
        self.assertAlmostEqual(f["rx_pps"], 100.0)
        self.assertAlmostEqual(f["rx_bytes_por_pkt"], 60.0)

    def test_huecos_y_retrocesos_se_descartan(self):
        v = Ventanas()
        v.alimentar(muestra(0.0, 0))
        self.assertIsNone(v.alimentar(muestra(6.0, 100)))     # hueco de 6 s
        self.assertIsNotNone(v.alimentar(muestra(8.0, 200)))
        self.assertIsNone(v.alimentar(muestra(10.0, 5)))      # el contador retrocede


if __name__ == "__main__":
    unittest.main()
