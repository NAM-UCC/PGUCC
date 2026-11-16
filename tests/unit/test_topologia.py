import os
import unittest

from pgucc.nucleo import topologia as T

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestSpineLeaf(unittest.TestCase):
    def setUp(self):
        self.t = T.spine_leaf(2, 3, 4)

    def test_tamanos(self):
        self.assertEqual(self.t.spines, [11, 12])
        self.assertEqual(self.t.leaves, [21, 22, 23])
        self.assertEqual(len(self.t.hosts), 12)

    def test_puertos_entre_switches(self):
        # leaf: puerto i+1 al spine i; spine: puerto j+1 al leaf j
        self.assertEqual(self.t.puerto_hacia(21, 11), 1)
        self.assertEqual(self.t.puerto_hacia(21, 12), 2)
        self.assertEqual(self.t.puerto_hacia(11, 23), 3)
        self.assertEqual(self.t.puerto_hacia(12, 22), 2)

    def test_sin_enlace_falla(self):
        with self.assertRaises(T.ErrorTopologia):
            self.t.puerto_hacia(21, 22)

    def test_hosts_y_bordes(self):
        h10 = self.t.host("h10")
        self.assertEqual((h10.ip, h10.mac, h10.switch, h10.puerto),
                         ("10.1.1.10", "00:00:00:00:00:0a", "s23", 4))
        self.assertEqual(h10.iface, "s23-eth4")
        bordes = self.t.bordes()
        self.assertEqual(len(bordes), 12)
        self.assertEqual(bordes[(21, 3)].nombre, "h1")

    def test_ida_y_vuelta_dict(self):
        t2 = T.desde_dict(T.a_dict(self.t))
        self.assertEqual(T.a_dict(t2), T.a_dict(self.t))

    def test_tamano_invalido(self):
        with self.assertRaises(T.ErrorTopologia):
            T.spine_leaf(2, 3, 0)
        with self.assertRaises(T.ErrorTopologia):
            T.spine_leaf(2, 10, 10)


class TestValidacion(unittest.TestCase):
    def base(self):
        return T.a_dict(T.spine_leaf(2, 2, 2))

    def assertInvalida(self, d, texto):
        with self.assertRaises(T.ErrorTopologia) as cm:
            T.desde_dict(d)
        self.assertIn(texto, str(cm.exception))

    def test_ip_fuera_de_la_red(self):
        d = self.base(); d["hosts"][0]["ip"] = "192.168.0.1"
        self.assertInvalida(d, "fuera de")

    def test_puerto_repetido(self):
        d = self.base(); d["hosts"][1]["port"] = d["hosts"][0]["port"]
        self.assertInvalida(d, "ya está en uso")

    def test_host_en_spine(self):
        d = self.base(); d["hosts"][0]["connected_to"] = "s11"
        self.assertInvalida(d, "leaf")

    def test_switch_inexistente(self):
        d = self.base(); d["links"][0]["target"] = "s99"
        self.assertInvalida(d, "no existe")

    def test_ip_repetida(self):
        d = self.base(); d["hosts"][1]["ip"] = d["hosts"][0]["ip"]
        self.assertInvalida(d, "IP repetido")

    def test_campo_faltante(self):
        d = self.base(); del d["hosts"][0]["mac"]
        self.assertInvalida(d, "falta")


class TestArchivoVersionado(unittest.TestCase):
    """red/topologia_12.yaml debe ser exactamente lo que genera spine_leaf(2,3,4)."""

    def test_coincide_con_la_fabrica(self):
        try:
            from pgucc.adaptadores import yaml_archivo
        except ImportError:
            self.skipTest("sin PyYAML")
        t = yaml_archivo.cargar_topologia(os.path.join(RAIZ, "red", "topologia_12.yaml"))
        self.assertEqual(T.a_dict(t), T.a_dict(T.spine_leaf(2, 3, 4)))


if __name__ == "__main__":
    unittest.main()
