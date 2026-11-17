import os
import unittest

from pgucc.nucleo import defensa_config as DC
from pgucc.nucleo.motor import Motor

CFG = {"modo": "bloquear", "prioridad": ["D3", "D1", "D4"], "duracion_max_s": 100,
       "vistas": {"D3": {"modelo": "D3", "umbral": "margen", "confirmar": 2, "bloquear": ["ip"], "duracion_s": 30},
                  "D1": {"modelo": "D1", "umbral": "margen", "confirmar": 2, "bloquear": ["tcp"], "duracion_s": 30},
                  "D4": {"modelo": "D4", "umbral": "modelo", "confirmar": 4, "bloquear": ["tcp"], "duracion_s": 60}}}


def motor(**cambios):
    d = dict(CFG)
    d.update(cambios)
    return Motor(DC.desde_dict(d), protegidos=["h9"])


def correr(m, host, secuencia, vista="D1", t0=0.0):
    """secuencia de '.'/'x' (sin/con alarma), una ventana cada 2 s."""
    eventos = []
    for i, c in enumerate(secuencia):
        eventos += m.procesar(host, {vista: c == "x"}, t0 + 2 * i)
    return eventos


def bloqueos(evs):
    return [e for e in evs if e["evento"] == "bloqueo"]


class TestMotor(unittest.TestCase):
    def test_confirma_con_racha(self):
        evs = correr(motor(), "h2", "x.x.xx")
        b = bloqueos(evs)
        self.assertEqual(len(b), 1)
        self.assertEqual((b[0]["ts"], b[0]["protocolos"], b[0]["aplicar"]), (10.0, ["tcp"], True))

    def test_d4_pide_mas_evidencia(self):
        self.assertEqual(bloqueos(correr(motor(), "h2", "xxx", vista="D4")), [])
        self.assertEqual(len(bloqueos(correr(motor(), "h2", "xxxx", vista="D4"))), 1)

    def test_no_repite_mientras_dura_y_reincidencia_duplica(self):
        m = motor()
        evs = correr(m, "h2", "x" * 40)                     # 80 s de ataque continuo
        b = bloqueos(evs)
        self.assertEqual([x["ts"] for x in b], [2.0, 32.0])  # 30 s y luego 60 s
        self.assertEqual([x["duracion_s"] for x in b], [30.0, 60.0])
        self.assertEqual(b[1]["reincidencia"], 1)

    def test_tope_de_duracion(self):
        b = bloqueos(correr(motor(), "h2", "x" * 200))
        self.assertEqual(max(x["duracion_s"] for x in b), 100.0)

    def test_protegido_avisa_una_vez_por_racha_y_nunca_bloquea(self):
        evs = correr(motor(), "h9", "xxxxx..xxx")
        self.assertEqual(bloqueos(evs), [])
        self.assertEqual(len([e for e in evs if e["evento"] == "protegido"]), 2)

    def test_prioridad_y_cobertura(self):
        m = motor()
        evs = []
        for i in range(3):
            evs += m.procesar("h2", {"D3": True, "D1": True}, 2.0 * i)
        b = bloqueos(evs)
        self.assertEqual([x["vista"] for x in b], ["D3"])     # D1 queda cubierta por "ip"
        self.assertTrue(any(e.get("cubierto_por") == ["D3"] for e in evs))

    def test_modo_observar(self):
        b = bloqueos(correr(motor(modo="observar"), "h2", "xx"))
        self.assertEqual((len(b), b[0]["aplicar"], b[0]["modo"]), (1, False, "observar"))

    def test_hosts_independientes(self):
        m = motor()
        evs = []
        for i in range(2):
            evs += m.procesar("h2", {"D1": True}, 2.0 * i) + m.procesar("h3", {"D1": i == 1}, 2.0 * i)
        self.assertEqual([x["host"] for x in bloqueos(evs)], ["h2"])


class TestConfig(unittest.TestCase):
    def test_invalidas(self):
        malas = [dict(CFG, modo="x"), dict(CFG, prioridad=["D1"]), dict(CFG, otra=1),
                 dict(CFG, vistas=dict(CFG["vistas"], D1=dict(CFG["vistas"]["D1"], bloquear=["http"]))),
                 dict(CFG, vistas=dict(CFG["vistas"], D1=dict(CFG["vistas"]["D1"], confirmar=0))),
                 dict(CFG, vistas=dict(CFG["vistas"], D1=dict(CFG["vistas"]["D1"], duracion_s=999))),
                 dict(CFG, vistas=dict(CFG["vistas"], D1=dict(CFG["vistas"]["D1"], umbral="otro")))]
        for d in malas:
            with self.assertRaises(DC.ErrorDefensa):
                DC.desde_dict(d)

    def test_archivo_del_repo(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("sin pyyaml")
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(raiz, "config", "defensa.yaml")) as f:
            d = DC.desde_dict(yaml.safe_load(f))
        self.assertEqual(d.prioridad, ("D3", "D2", "D1", "D4"))
        self.assertEqual(d.vistas["D4"].confirmar, 4)


if __name__ == "__main__":
    unittest.main()
