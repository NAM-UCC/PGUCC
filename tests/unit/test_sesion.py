"""casos.sesion con dobles falsos: reloj virtual, procesos controlables, sin red."""

import signal
import unittest

from pgucc.casos import sesion as S
from pgucc.nucleo import plan as P
from pgucc.nucleo import topologia as T
from pgucc.nucleo.plan import Evento, Plan, Servidor

TOPO = T.spine_leaf(2, 1, 4)            # h1..h4


class Reloj:
    def __init__(self):
        self.t = 1000.0
        self.saltos = {}                 # instante -> segundos extra (congelamiento)

    def ahora(self):
        return self.t

    def dormir(self, s):
        antes = self.t
        self.t += s
        for momento, extra in list(self.saltos.items()):
            if antes < momento <= self.t:
                self.t += extra
                del self.saltos[momento]


class Proc:
    def __init__(self, reloj, muere_en=None, rc_inmediato=None):
        self.reloj, self.muere_en, self.rc_inmediato = reloj, muere_en, rc_inmediato
        self.pid = id(self) % 100000
        self.muerto = False

    def poll(self):
        if self.rc_inmediato is not None:
            return self.rc_inmediato
        if self.muerto:
            return -15
        if self.muere_en is not None and self.reloj.ahora() >= self.muere_en:
            return 1
        return None

    def matar(self):
        self.muerto = True


class Lanzador:
    def __init__(self, reloj):
        self.reloj = reloj
        self.congelar_en = {}            # fragmento de cmd -> segundos que "tarda" lanzar
        self.lanzados = []               # (host, cmd, t)
        self.reglas = {}                 # (host, fragmento cmd) -> kwargs de Proc
        self.limpiados = None

    def lanzar(self, host, cmd, max_s):
        kw = {}
        for (h, frag), v in self.reglas.items():
            if h == host and frag in cmd:
                kw = dict(v)
        if "muere_tras" in kw:
            kw["muere_en"] = self.reloj.ahora() + kw.pop("muere_tras")
        for frag, extra in list(self.congelar_en.items()):
            if frag in cmd:              # la VM se congela mientras lanza
                self.reloj.t += extra
                del self.congelar_en[frag]
        p = Proc(self.reloj, **kw)
        self.lanzados.append((host, cmd, self.reloj.ahora(), p))
        return p

    def limpiar(self, hosts):
        self.limpiados = list(hosts)


class Red:
    def __init__(self, falla=False):
        self.falla, self.iniciada, self.detenida = falla, False, False

    def iniciar(self):
        if self.falla:
            raise RuntimeError("controlador caído")
        self.iniciada = True

    def detener(self):
        self.detenida = True


class Grabador:
    def __init__(self):
        self.iniciado = self.detenido = False

    def iniciar(self):
        self.iniciado = True

    def detener(self):
        self.detenido = True


class Almacen:
    carpeta = "/memoria"

    def __init__(self):
        self.json, self.lineas, self.cerrado = {}, {}, False

    def escribir_json(self, nombre, datos):
        self.json[nombre] = datos

    def jsonl(self, nombre):
        return self.lineas.setdefault(nombre, []).append

    def cerrar(self):
        self.cerrado = True


def plan_basico(dur=60):
    ataque = Evento("e1", P.ATAQUE, ("h1", "h2"), ("h4",), 10.0, 30.0,
                    "hping3 -S -p 80 -i u1000 10.1.1.4", attack_type="syn_flood", rate_pps=1000.0)
    legit = Evento("e0", P.NORMAL, ("h3",), ("h4",), 2.0, 50.0,
                   "ping -i 0.5 10.1.1.4", traffic_type="ping", params={"intervalo_s": 0.5})
    return Plan("t-000", "t", 0, 1, dur, 5, False,
                {"h1": "attacker", "h2": "attacker", "h3": "legit", "h4": "victim"},
                (Servidor("h4", "http", 80, "python3 -m http.server 80"),), (legit, ataque))


class TestSesion(unittest.TestCase):
    def setUp(self):
        self.reloj = Reloj()
        self.lanz = Lanzador(self.reloj)
        self.red, self.grab, self.alm = Red(), Grabador(), Almacen()

    def correr(self, plan=None, **kw):
        return S.ejecutar_sesion(plan or plan_basico(), TOPO, self.red, self.lanz, self.grab,
                                 self.alm, self.reloj, meta={"session_id": "SID"},
                                 log=lambda m: None, **kw)

    def etq(self, host=None, motivo=None):
        return [l for l in self.alm.lineas["etiquetas.jsonl"]
                if (host is None or l["host"] == host) and (motivo is None or l["motivo"] == motivo)]

    def test_sesion_completa(self):
        r = self.correr()
        self.assertEqual(r.estado, S.COMPLETA)
        self.assertTrue(self.red.detenida and self.grab.iniciado and self.grab.detenido)
        self.assertTrue(self.alm.cerrado)
        sj = self.alm.json["sesion.json"]
        self.assertEqual((sj["estado"], sj["origen"], sj["lote"]), ("completa", "automatico", "t"))
        self.assertEqual(sj["hosts"]["h4"]["iface"], "s21-eth6")
        self.assertIn("huella", self.alm.json["plan.json"])
        self.assertEqual(self.lanz.limpiados, ["h1", "h2", "h3", "h4"])

    def test_inicio_y_fin_a_su_hora(self):
        self.correr()
        ini = self.etq("h1", "inicio_programado")[0]
        fin = self.etq("h1", "fin_programado")[0]
        t0 = self.alm.json["sesion.json"]["inicio_ts"]
        self.assertAlmostEqual(ini["ts"] - t0, 10.0, delta=0.3)       # hora de lanzamiento
        self.assertAlmostEqual(fin["ts"] - t0, 30.0, delta=0.3)
        self.assertEqual((ini["label_ataque"], ini["attack_type"]), (1, "syn_flood"))
        v = self.etq("h4", "inicio_programado")
        self.assertEqual(len(v), 1)                                    # 2 fuentes, 1 cambio

    def test_una_fuente_por_proceso(self):
        self.correr()
        ataques = [x for x in self.lanz.lanzados if "hping3" in x[1]]
        self.assertEqual(sorted(h for h, *_ in ataques), ["h1", "h2"])

    def test_proceso_murio(self):
        self.lanz.reglas[("h1", "hping3")] = {"muere_tras": 5}
        self.correr()
        m = self.etq("h1", "proceso_murio")
        self.assertEqual(len(m), 1)
        t0 = self.alm.json["sesion.json"]["inicio_ts"]
        self.assertAlmostEqual(m[0]["ts"] - t0, 15.0, delta=0.6)      # < 1 s de retraso
        # h2 sigue atacando: la víctima sigue siendo víctima hasta el fin
        self.assertEqual(self.etq("h4", "proceso_murio"), [])

    def test_fallo_arranque(self):
        self.lanz.reglas[("h2", "hping3")] = {"rc_inmediato": 127}
        self.correr()
        self.assertEqual(len(self.etq("h2", "fallo_arranque")), 1)
        self.assertTrue(all(l["label_ataque"] == 0 for l in self.etq("h2")))

    def test_red_falla(self):
        self.red.falla = True
        r = self.correr()
        self.assertEqual(r.estado, S.FALLIDA)
        sj = self.alm.json["sesion.json"]
        self.assertIn("controlador caído", sj["error"])
        self.assertIsNone(self.lanz.limpiados)                       # nunca hubo red
        self.assertTrue(self.alm.cerrado)

    def test_lag_marca_anomala(self):
        self.reloj.saltos[1020.0] = 8.0                               # VM congelada 8 s
        r = self.correr()
        self.assertEqual(r.estado, S.ANOMALA)
        self.assertGreaterEqual(r.lag_max_s, 7.9)
        self.assertEqual(len(self.alm.json["sesion.json"]["lags"]), 1)

    def test_congelamiento_fuera_del_dormir_tambien_cuenta(self):
        # Caso real del 2026-11-16: 64 s congelada mientras hacía otra cosa.
        self.lanz.congelar_en["hping3"] = 20.0
        r = self.correr()
        self.assertEqual(r.estado, S.ANOMALA)
        self.assertGreaterEqual(r.lag_max_s, 19.9)

    def test_lag_pequeno_no_marca(self):
        self.reloj.saltos[1020.0] = 1.0
        self.assertEqual(self.correr().estado, S.COMPLETA)

    def test_ctrl_c_cierra_limpio(self):
        original = self.reloj.dormir
        estado = {"n": 0}

        def dormir(s):
            estado["n"] += 1
            if estado["n"] == 20:
                raise KeyboardInterrupt
            original(s)
        self.reloj.dormir = dormir
        with self.assertRaises(KeyboardInterrupt):
            self.correr()
        self.assertEqual(self.alm.json["sesion.json"]["estado"], "interrumpida")
        self.assertEqual(self.etq()[-1]["motivo"], "fin_sesion")
        self.assertTrue(self.red.detenida and self.grab.detenido)
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def test_procesos_vivos_al_cortar_se_cierran_en_etiquetas(self):
        original = self.reloj.dormir
        estado = {"n": 0}

        def dormir(s):
            estado["n"] += 1
            if self.reloj.t > 1015:          # en pleno ataque
                raise KeyboardInterrupt
            original(s)
        self.reloj.dormir = dormir
        with self.assertRaises(KeyboardInterrupt):
            self.correr()
        fin = [l for l in self.etq("h1") if l["motivo"] == "fin_sesion"][0]
        self.assertEqual(fin["label_ataque"], 0)
        self.assertTrue(all(p.muerto for *_, p in self.lanz.lanzados))


class TestRecortar(unittest.TestCase):
    def test_recortar(self):
        p = P.recortar(plan_basico(), 20)
        self.assertEqual(p.duracion_s, 20)
        self.assertTrue(all(e.fin_s <= 20 for e in p.eventos))
        self.assertIn("recortado", p.plan_id)


if __name__ == "__main__":
    unittest.main()
