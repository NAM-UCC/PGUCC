"""Unión contadores ↔ etiquetas por ventana (portada de proyecto-grado)."""

import unittest

from pgucc.nucleo import features, vistas
from pgucc.nucleo import ventanas as V

BORDES = {(21, 3): ("h1", "s21-eth3"), (23, 3): ("h10", "s23-eth3")}


def stat(ts, dpid, rx, tx, tam=60):
    return {"ts": ts, "dpid": dpid, "port": 3, "rx_pkts": rx, "rx_bytes": rx * tam,
            "tx_pkts": tx, "tx_bytes": tx * tam}


def etq(ts, host, role, la=0, lv=0, at=None, tt=None):
    return {"ts": ts, "host": host, "role": role, "label_ataque": la, "label_victim": lv,
            "attack_type": at, "traffic_type": tt}


class TestVentanas(unittest.TestCase):
    def test_deltas_etiquetas_y_features(self):
        # 0–4 s (dos ventanas). h1 ataca a h10 de 1 a 3 s.
        stats = [stat(0, 21, 0, 0), stat(2, 21, 100, 0), stat(4, 21, 250, 0),
                 stat(0, 23, 0, 0), stat(2, 23, 0, 100), stat(4, 23, 0, 250)]
        et = [etq(0, "h1", "attacker"), etq(0, "h10", "victim"),
              etq(1, "h1", "attacker", la=1, at="syn_flood"), etq(1, "h10", "victim", lv=1),
              etq(3, "h1", "attacker"), etq(3, "h10", "victim")]
        filas = V.construir_filas("T-0", 0.0, 4.0, BORDES, stats, et)
        self.assertEqual(len(filas), 4)
        self.assertEqual(list(filas[0]), V.CAMPOS)
        f = [r for r in filas if r["host"] == "h1" and r["win_inicio"] == 0.0][0]
        self.assertEqual((f["d_rx_pkts"], f["label_ataque"], f["transition"], f["attack_type"]),
                         (100, 1, 1, "syn_flood"))
        self.assertEqual(f["rx_pps"], 50.0)
        self.assertEqual(f["rx_bytes_por_pkt"], 60.0)
        g = [r for r in filas if r["host"] == "h10" and r["win_inicio"] == 0.0][0]
        self.assertEqual((g["d_tx_pkts"], g["label_victim"]), (100, 1))

    def test_role_de_mayor_prioridad_en_la_ventana(self):
        et = [etq(0, "h1", "idle"), etq(1, "h1", "attacker", la=1, at="udp_flood")]
        e = V.etiqueta_ventana(et, 0.0, 2.0)
        self.assertEqual((e["role"], e["label_ataque"]), ("attacker", 1))

    def test_etiqueta_se_copia_no_se_calcula(self):
        stats = [stat(0, 21, 0, 0), stat(2, 21, 99999, 0)]
        filas = V.construir_filas("T", 0.0, 2.0, BORDES, stats,
                                  [etq(0, "h1", "legit", tt="iperf_tcp")])
        self.assertEqual((filas[0]["label_ataque"], filas[0]["traffic_type"]), (0, "iperf_tcp"))

    def test_muestreo_desalineado_no_da_ventanas_en_cero(self):
        stats = [stat(round(i * 2.02, 2), 21, round(i * 2.02 * 100), 0) for i in range(21)]
        filas = V.construir_filas("T", 0.0, 40.0, BORDES, stats, [etq(0, "h1", "legit")])
        self.assertGreaterEqual(len(filas), 19)
        for r in filas:
            self.assertEqual((r["d_rx_pkts"], r["muestreo_ok"]), (200, 1))

    def test_hueco_de_muestreo_se_marca(self):
        stats = [stat(0, 21, 0, 0), stat(2, 21, 200, 0), stat(12, 21, 1200, 0), stat(14, 21, 1400, 0)]
        filas = {r["win_inicio"]: r for r in
                 V.construir_filas("T", 0.0, 14.0, BORDES, stats, [etq(0, "h1", "legit")])}
        self.assertEqual(filas[0.0]["muestreo_ok"], 1)
        self.assertEqual((filas[6.0]["muestreo_ok"], filas[6.0]["d_rx_pkts"]), (0, 200))
        self.assertEqual(filas[12.0]["muestreo_ok"], 1)

    def test_puertos_que_no_son_borde_se_ignoran(self):
        stats = [dict(stat(0, 21, 0, 0), port=1), dict(stat(2, 21, 5, 0), port=1)]
        self.assertEqual(V.construir_filas("T", 0.0, 2.0, BORDES, stats, []), [])


class TestFeatures(unittest.TestCase):
    def test_por_segundo(self):
        f = features.calcular(200, 12000, 10, 600, 2.0)
        self.assertEqual(list(f), features.FEATURES)
        self.assertEqual((f["rx_pps"], f["rx_Bps"], f["rx_bytes_por_pkt"]), (100.0, 6000.0, 60.0))
        self.assertAlmostEqual(f["ratio_tx_rx_pkts"], 10 / 201)

    def test_sin_paquetes(self):
        f = features.calcular(0, 0, 0, 0, 2.0)
        self.assertEqual((f["rx_bytes_por_pkt"], f["ratio_tx_rx_pkts"]), (0.0, 0.0))

    def test_ventana_invalida(self):
        with self.assertRaises(ValueError):
            features.calcular(1, 1, 1, 1, 0)


class TestVistas(unittest.TestCase):
    def test_clasificar(self):
        self.assertEqual(vistas.clasificar({"label_ataque": "1", "attack_type": "syn_flood"}, "D1"), 1)
        self.assertIsNone(vistas.clasificar({"label_ataque": 1, "attack_type": "udp_flood"}, "D1"))
        self.assertEqual(vistas.clasificar({"label_ataque": 0, "attack_type": ""}, "D3"), 0)

    def test_tipos_y_archivo(self):
        self.assertEqual(vistas.tipos_de("D2"), ["icmp_flood", "udp_flood"])
        self.assertEqual(vistas.archivo("D4"), "D4_baja_tasa.csv")

    def test_util(self):
        self.assertFalse(vistas.util({"muestreo_ok": "0", "transition": "0"}))
        self.assertFalse(vistas.util({"muestreo_ok": 1, "transition": 1}))
        self.assertTrue(vistas.util({"muestreo_ok": 1, "transition": 1}, excluir_transiciones=False))
