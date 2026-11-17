import os
import unittest

from pgucc.nucleo import protocolo as P

BASE = {"dataset": "dataset-v1", "lote_entrenamiento": "entrenamiento", "lote_prueba": "prueba",
        "semilla": 2026, "k_externo": 5, "k_interno": 3, "tope_fpr": 0.01,
        "vistas": ["D1", "D2", "D3", "D4"]}


def con(**cambios):
    d = dict(BASE)
    d.update(cambios)
    return d


class TestProtocolo(unittest.TestCase):
    def test_valido(self):
        p = P.desde_dict(BASE, "abc")
        self.assertEqual((p.k_externo, p.k_interno, p.tope_fpr), (5, 3, 0.01))
        self.assertEqual(p.vistas, ("D1", "D2", "D3", "D4"))
        self.assertEqual(p.sha256, "abc")

    def test_invalidos(self):
        malos = [con(k_externo=1), con(k_interno=True), con(tope_fpr=0), con(tope_fpr=1.5),
                 con(vistas=["D9"]), con(vistas=["D1", "D1"]), con(vistas=[]),
                 con(lote_prueba="entrenamiento"), con(dataset="../x"), con(extra=1)]
        sin = dict(BASE)
        del sin["semilla"]
        for d in malos + [sin, "no-es-mapa"]:
            with self.assertRaises(P.ErrorProtocolo, msg=str(d)):
                P.desde_dict(d)

    def test_archivo_del_repo(self):
        try:
            from pgucc.adaptadores import yaml_archivo
        except ImportError:
            self.skipTest("sin pyyaml")
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        p = yaml_archivo.cargar_protocolo(os.path.join(raiz, "config", "modelado.yaml"))
        self.assertEqual(p.dataset, "dataset-v1")
        self.assertEqual(len(p.sha256), 64)


if __name__ == "__main__":
    unittest.main()
