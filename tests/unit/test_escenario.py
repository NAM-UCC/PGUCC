import glob
import os
import unittest

from pgucc.nucleo import escenario as ES
from pgucc.nucleo import topologia

TOPO = topologia.spine_leaf(2, 3, 4)
BASE = {"nombre": "x", "duracion_s": 100,
        "legitimo": [{"tipo": "http", "desde": "h1", "hacia": "h10", "inicio": 0, "fin": 100}],
        "ataques": [{"tipo": "syn_flood", "desde": ["h3", "h4"], "hacia": "h10", "inicio": 20, "fin": 60,
                     "tasa_pps": 1000}]}


def con(**c):
    d = dict(BASE)
    d.update(c)
    return d


class TestEscenario(unittest.TestCase):
    def test_plan(self):
        e = ES.desde_dict(BASE, TOPO)
        p = e["plan"]
        self.assertEqual((p.plan_id, p.duracion_s, p.sin_ataque), ("escenario-x", 100, False))
        self.assertEqual(p.roles["h3"], "attacker")
        self.assertEqual(p.roles["h10"], "victim")
        self.assertEqual(p.roles["h1"], "legit")
        self.assertEqual(p.roles["h12"], "idle")
        self.assertEqual(e["protegidos"], ["h10"])
        self.assertEqual(e["defensa"], "bloquear")
        self.assertEqual([s.servidor for s in p.servidores], ["http"])
        a = p.ataques()[0]
        self.assertEqual((a.sources, a.inicio_s, a.fin_s, a.rate_pps), (("h3", "h4"), 20.0, 60.0, 1000.0))

    def test_reproducible(self):
        from pgucc.nucleo.huella import huella
        self.assertEqual(huella(ES.desde_dict(BASE, TOPO)["plan"]), huella(ES.desde_dict(BASE, TOPO)["plan"]))

    def test_invalidos(self):
        malos = [con(nombre=""), con(duracion_s=5), con(defensa="atacar"), con(otra=1),
                 con(ataques=[dict(BASE["ataques"][0], tipo="xmas")]),
                 con(ataques=[dict(BASE["ataques"][0], desde=["h99"])]),
                 con(ataques=[dict(BASE["ataques"][0], hacia="h3")]),
                 con(ataques=[dict(BASE["ataques"][0], fin=500)]),
                 con(ataques=[dict(BASE["ataques"][0], tasa_pps=0)]),
                 con(legitimo=[dict(BASE["legitimo"][0], desde=["h1", "h2"])]),
                 con(legitimo=[], ataques=[])]
        for d in malos:
            with self.assertRaises(ES.ErrorEscenario, msg=str(d)):
                ES.desde_dict(d, TOPO)

    def test_escenarios_del_repo(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("sin pyyaml")
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        archivos = sorted(glob.glob(os.path.join(raiz, "escenarios", "*.yaml")))
        self.assertGreaterEqual(len(archivos), 3)
        for a in archivos:
            with open(a) as f:
                e = ES.desde_dict(yaml.safe_load(f), TOPO)
            self.assertTrue(e["plan"].eventos, a)


if __name__ == "__main__":
    unittest.main()
