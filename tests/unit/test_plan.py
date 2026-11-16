import ipaddress
import random
import unittest

from pgucc.nucleo import experimento as X
from pgucc.nucleo import huella as H
from pgucc.nucleo import plan as P
from pgucc.nucleo import topologia as T
from tests.unit.comun import experimento_dict

TOPO = T.spine_leaf(2, 3, 4)


def _exp(**c):
    return X.desde_dict(experimento_dict(**c))


class TestLote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exp = _exp()
        cls.ent = P.plan_lote(cls.exp, TOPO, "entrenamiento")
        cls.pru = P.plan_lote(cls.exp, TOPO, "prueba")

    def test_determinista(self):
        otra = P.plan_lote(self.exp, TOPO, "entrenamiento")
        self.assertEqual([p.a_dict() for p in otra], [p.a_dict() for p in self.ent])

    def test_cobertura_minima(self):
        for planes, lote in ((self.ent, "entrenamiento"), (self.pru, "prueba")):
            cob = P.cobertura(planes)
            minimo = self.exp.lotes[lote].min_sesiones_por_tipo
            for t in self.exp.tipos_ataque:
                self.assertGreaterEqual(cob.get(t, 0), minimo, (lote, t))

    def test_cobertura_pareja(self):
        cob = P.cobertura(self.ent)
        self.assertLessEqual(max(cob.values()) - min(cob.values()), 1)

    def test_sin_tipos_repetidos_en_una_sesion(self):
        for p in self.ent + self.pru:
            tipos = [e.attack_type for e in p.ataques()]
            self.assertEqual(len(tipos), len(set(tipos)))

    def test_sesiones_sin_ataque(self):
        sin = [p for p in self.ent if p.sin_ataque]
        self.assertEqual(len(sin), round(0.1 * 28))
        for p in sin:
            self.assertEqual(p.ataques(), [])

    def test_ataques_por_sesion_y_sin_solape(self):
        for p in self.ent + self.pru:
            ats = sorted(p.ataques(), key=lambda e: e.inicio_s)
            if not p.sin_ataque:
                self.assertTrue(2 <= len(ats) <= 3, p.plan_id)
            for a, b in zip(ats, ats[1:]):
                self.assertLessEqual(a.fin_s + 5 - 1e-6, b.inicio_s, p.plan_id)
            for a in ats:
                self.assertGreaterEqual(a.inicio_s, 15)
                self.assertLessEqual(a.fin_s, 300 - 5 + 1e-6)
                self.assertTrue(30 - 1e-6 <= a.fin_s - a.inicio_s <= 75 + 1e-6)

    def test_huellas_unicas_y_lotes_disjuntos(self):
        he = [H.huella(p) for p in self.ent]
        hp = [H.huella(p) for p in self.pru]
        self.assertEqual(H.duplicadas(he + hp), [])
        self.assertEqual(H.compartidas({"entrenamiento": he, "prueba": hp}), [])

    def test_ids(self):
        self.assertEqual(self.ent[3].plan_id, "entrenamiento-003")
        self.assertNotEqual(self.ent[0].semilla_sesion, self.pru[0].semilla_sesion)

    def test_lote_insuficiente(self):
        d = experimento_dict()
        d["lotes"]["prueba"]["n_sesiones"] = 4
        d["lotes"]["prueba"]["min_sesiones_por_tipo"] = 3
        with self.assertRaises(X.ErrorExperimento):
            P.plan_lote(X.desde_dict(d), TOPO, "prueba")


class TestSesion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.planes = P.plan_lote(_exp(), TOPO, "entrenamiento")

    def test_roles(self):
        for p in self.planes:
            r = list(p.roles.values())
            self.assertEqual(len(r), 12)
            self.assertIn(r.count("victim"), (1, 2))
            self.assertTrue(2 <= r.count("attacker") <= 5)
            self.assertGreaterEqual(r.count("legit"), 1)

    def test_ataques_desde_atacantes_hacia_victimas(self):
        for p in self.planes:
            for e in p.ataques():
                self.assertTrue(all(p.roles[h] == "attacker" for h in e.sources))
                self.assertTrue(all(p.roles[h] == "victim" for h in e.targets))

    def test_objetivos_dentro_del_lab(self):
        red = ipaddress.ip_network("10.1.1.0/24")
        ips = {h.nombre: h.ip for h in TOPO.hosts}
        for p in self.planes:
            for e in p.eventos:
                for t in e.targets:
                    self.assertIn(ipaddress.ip_address(ips[t]), red)
                    self.assertIn(ips[t], e.cmd)

    def test_tasas(self):
        for p in self.planes:
            for e in p.ataques():
                lo, hi = (10, 50) if e.attack_type == "syn_low_rate" else (200, 3000)
                self.assertTrue(lo <= e.rate_pps <= hi)

    def test_legitimo_intermitente(self):
        for p in self.planes:
            por_cliente = {}
            for e in p.eventos:
                if e.kind == P.NORMAL:
                    por_cliente.setdefault(e.sources[0], []).append(e)
            for h, evs in por_cliente.items():
                self.assertEqual(p.roles[h], "legit")
                evs.sort(key=lambda e: e.inicio_s)
                for a, b in zip(evs, evs[1:]):
                    self.assertLess(a.fin_s, b.inicio_s)        # hay pausas
                self.assertEqual(len({e.cmd.split(" -t ")[0] for e in evs}), 1)  # mismo tipo y tasa

    def test_iperf_dura_mas_que_el_evento(self):
        for p in self.planes:
            for e in p.eventos:
                if " -t " in e.cmd:
                    t = int(e.cmd.split(" -t ")[1].split()[0])
                    self.assertGreaterEqual(t, e.fin_s - e.inicio_s + 1, e.cmd)

    def test_flash_crowd(self):
        fcs = [e for p in self.planes for e in p.eventos if e.kind == P.FLASH_CROWD]
        self.assertGreater(len(fcs), 0)
        for p in self.planes:
            for e in p.eventos:
                if e.kind == P.FLASH_CROWD:
                    self.assertTrue(3 <= len(e.sources) <= 5)
                    self.assertTrue(all(p.roles[h] == "legit" for h in e.sources))
                    self.assertIn((e.targets[0], "http", 80),
                                  {(s.host, s.servidor, s.puerto) for s in p.servidores})

    def test_servidor_para_cada_cliente(self):
        for p in self.planes:
            serv = {(s.host, s.puerto) for s in p.servidores}
            for e in p.eventos:
                if e.kind != P.ATAQUE and e.traffic_type != "ping":
                    self.assertIn((e.targets[0], e.puerto), serv)

    def test_ida_y_vuelta_dict(self):
        p = self.planes[5]
        self.assertEqual(P.plan_desde_dict(p.a_dict()), p)


class TestRepartir(unittest.TestCase):
    def test_tipos_distintos_y_cupos(self):
        exp = _exp()
        lote = exp.lotes["entrenamiento"]
        reparto = P.repartir_tipos(exp, lote, random.Random(1))
        self.assertEqual(len(reparto), 28)
        for tipos in reparto:
            self.assertEqual(len(tipos), len(set(tipos)))


class TestHuella(unittest.TestCase):
    def test_ignora_identificadores(self):
        p = P.plan_lote(_exp(), TOPO, "prueba")[2]
        otro = p._replace(plan_id="x-999", lote="x", idx=999, semilla_sesion=1)
        self.assertEqual(H.huella(p), H.huella(otro))

    def test_cambia_con_el_contenido(self):
        p = P.plan_lote(_exp(), TOPO, "prueba")[2]
        e0 = p.eventos[0]
        otro = p._replace(eventos=(e0._replace(inicio_s=e0.inicio_s + 1),) + p.eventos[1:])
        self.assertNotEqual(H.huella(p), H.huella(otro))

    def test_compartidas(self):
        self.assertEqual(H.compartidas({"a": ["1", "2"], "b": ["3", "2"]}), ["2"])
        self.assertEqual(H.duplicadas(["1", "2", "1"]), ["1"])
