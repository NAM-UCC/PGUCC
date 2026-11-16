"""Fusión y lotes (1.6) con dobles: admisión, vistas, conteos, reanudación."""

import unittest

from pgucc.casos import fusion as CF
from pgucc.casos import lote as CL
from pgucc.nucleo import experimento, plan
from pgucc.nucleo import fusion as F
from pgucc.nucleo import topologia as T
from pgucc.nucleo.huella import huella
from tests.unit.comun import experimento_dict

SHA = "abc"


def info(sid, lote="entrenamiento", huella_="h1", **cambios):
    d = {"session_id": sid, "lote": lote, "plan_id": sid, "huella": huella_,
         "estado": "completa", "origen": "automatico", "defensa_activa": False,
         "validacion": "ok", "experimento_sha256": SHA, "inicio_ts": 1000.0,
         "carpeta": sid, "lag_max_s": 0.04}
    d.update(cambios)
    return d


class TestAdmision(unittest.TestCase):
    def test_motivos(self):
        casos = {"estado:anomala": {"estado": "anomala"},
                 "origen:recortada": {"origen": "recortada"},
                 "defensa_activa": {"defensa_activa": True},
                 "validacion:rechazada": {"validacion": "rechazada"},
                 "validacion:None": {"validacion": None},
                 "otro_experimento": {"experimento_sha256": "zzz"}}
        for motivo, cambio in casos.items():
            self.assertEqual(F.motivo_rechazo(info("s", **cambio), SHA), motivo)
        self.assertIsNone(F.motivo_rechazo(info("s"), SHA))

    def test_huella_repetida_entra_la_primera(self):
        a, r = F.admitir([info("b", huella_="x", inicio_ts=2), info("a", huella_="x", inicio_ts=1),
                          info("c", huella_="y")], SHA)
        self.assertEqual([i["session_id"] for i in a], ["a", "c"])
        self.assertEqual(r, {"b": "huella_repetida:a"})

    def test_huella_mala_no_bloquea_a_la_buena(self):
        a, r = F.admitir([info("a", huella_="x", validacion="rechazada", inicio_ts=1),
                          info("b", huella_="x", inicio_ts=2)], SHA)
        self.assertEqual([i["session_id"] for i in a], ["b"])

    def test_huella_compartida_entre_lotes_aborta(self):
        with self.assertRaises(F.ErrorFusion):
            F.admitir([info("a", huella_="x"), info("b", lote="prueba", huella_="x")], SHA)


def fila(i, label=0, at="", transition=0, muestreo=1, host="h1"):
    return {"session_id": "s", "host": host, "dpid": "21", "port": "3", "iface": "s21-eth3",
            "win_inicio": str(1000 + 2 * i), "win_fin": str(1002 + 2 * i),
            "d_rx_pkts": "200", "d_rx_bytes": "12000", "d_tx_pkts": "10", "d_tx_bytes": "600",
            "rx_pps": "999", "label_ataque": str(label), "label_victim": "0",
            "role": "attacker" if label else "legit", "attack_type": at, "traffic_type": "",
            "transition": str(transition), "muestreo_ok": str(muestreo)}


FILAS = [fila(0), fila(1, 1, "syn_flood"), fila(2, 1, "udp_flood"), fila(3, transition=1),
         fila(4, muestreo=0), fila(5, 1, "syn_low_rate")]


class TestRepartir(unittest.TestCase):
    def test_vistas_y_descartes(self):
        c = F.Conteo()
        m, pv, d = F.repartir(FILAS, "entrenamiento", "s", 1000.0, c)
        self.assertEqual(d, {"huecos": 1, "transicion": 1})
        self.assertEqual(len(m), 4)
        self.assertEqual(m[1]["rx_pps"], 100.0)            # recalculada, no la del CSV
        self.assertEqual(m[1]["t_rel"], 2.0)
        self.assertEqual(m[1]["lote"], "entrenamiento")
        self.assertEqual([r["label"] for r in pv["D1"]], [0, 1])          # udp y low fuera
        self.assertEqual([r["label"] for r in pv["D2"]], [0, 1])
        self.assertEqual([r["label"] for r in pv["D4"]], [0, 1])
        self.assertEqual([r["label"] for r in pv["D3"]], [0])
        self.assertEqual(set(F.COLUMNAS_VISTA), set(pv["D1"][0]))

    def test_conteo_y_aptitud(self):
        c = F.Conteo()
        F.repartir(FILAS, "entrenamiento", "s1", 1000.0, c)
        F.repartir(FILAS, "prueba", "s2", 1000.0, c)
        r = c.resumen({"entrenamiento": "entrenamiento", "prueba": "prueba"})
        self.assertEqual(r["D1"]["entrenamiento"]["por_tipo"], {"syn_flood": 1})
        self.assertFalse(r["D1"]["entrenamiento"]["apta"])      # 1 sesión < 2
        self.assertTrue(r["D1"]["prueba"]["apta"])               # en prueba basta 1
        self.assertEqual(r["maestro"]["entrenamiento"]["positivos"], 3)


class Almacen:
    def __init__(self, destino):
        self.destino = destino

    def escribir_json(self, n, d):
        self.destino[n] = d

    def escribir_csv(self, n, campos, filas):
        self.destino[n] = list(filas)

    def cerrar(self):
        self.destino["_cerrado"] = True


class Repo:
    def __init__(self, infos=(), filas=None):
        self.lista = list(infos)
        self.filas = filas or {}
        self.datasets = {}
        self.lotes = {}
        self.libre = 50.0

    def infos(self, lote):
        return [i for i in self.lista if i["lote"] == lote]

    def filas_maestro(self, carpeta):
        return self.filas[carpeta]

    def existe_dataset(self, n):
        return n in self.datasets

    def almacen_dataset(self, n, vaciar=False):
        return Almacen(self.datasets.setdefault(n, {}))

    def almacen_lote(self, n):
        return Almacen(self.lotes.setdefault(n, {}))

    def libre_gb(self):
        return self.libre


class TestCasoFusion(unittest.TestCase):
    def test_dataset(self):
        repo = Repo([info("a"), info("b", huella_="h2", validacion="rechazada"),
                     info("c", lote="prueba", huella_="h3")], {"a": FILAS, "c": FILAS})
        r = CF.fusionar(repo, "ds", ["entrenamiento", "prueba"], SHA,
                        {"entrenamiento": "entrenamiento", "prueba": "prueba"})
        ds = repo.datasets["ds"]
        self.assertEqual(r["aceptadas_por_lote"], {"entrenamiento": 1, "prueba": 1})
        self.assertEqual(r["sesiones_rechazadas"], {"b": "validacion:rechazada"})
        self.assertEqual(len(ds["maestro.csv"]), 8)
        self.assertEqual({x["lote"] for x in ds["D1_tcp_flood.csv"]}, {"entrenamiento", "prueba"})
        self.assertIn("resumen.json", ds)
        with self.assertRaises(F.ErrorFusion):
            CF.fusionar(repo, "ds", ["entrenamiento"], SHA, {})      # ya existe

    def test_sin_validas(self):
        with self.assertRaises(F.ErrorFusion):
            CF.fusionar(Repo([info("a", estado="anomala")]), "x", ["entrenamiento"], SHA, {})


class TestGenerarLote(unittest.TestCase):
    def setUp(self):
        exp = experimento.desde_dict(experimento_dict(), sha256=SHA)
        self.lote = exp.lotes["prueba"]
        self.planes = plan.plan_lote(exp, T.spine_leaf(2, 3, 4), "prueba")[:3]

    def _correr(self, repo, resultados):
        """Simula correr: agrega la sesión al repo con el resultado siguiente."""
        llamadas = []

        def correr(p):
            val = resultados.pop(0)
            sid = "{}-{}".format(p.plan_id, len(llamadas))
            llamadas.append(sid)
            repo.lista.append(info(sid, lote="prueba", plan_id=p.plan_id, huella_=huella(p),
                                   validacion=val, inicio_ts=len(llamadas)))
            return {"session_id": sid, "estado": "completa", "validacion": val}
        return correr, llamadas

    def test_reintenta_y_reanuda(self):
        repo = Repo()
        correr, llamadas = self._correr(repo, ["ok", "rechazada", "ok", "rechazada", "rechazada"])
        d = CL.generar_lote(self.planes, self.lote, SHA, repo, correr, reintentos=1, log=lambda m: 0)
        self.assertEqual(len(llamadas), 5)               # 1 + 2 + 2
        self.assertEqual(d["hechos"], 2)
        self.assertEqual([s["hecho"] for s in d["sesiones"]], [True, True, False])
        self.assertEqual(len(d["sesiones"][1]["intentos"]), 2)
        self.assertIs(repo.lotes["prueba"]["lote.json"], d)
        # relanzar: solo corre lo que falta
        correr2, llamadas2 = self._correr(repo, ["ok"])
        d = CL.generar_lote(self.planes, self.lote, SHA, repo, correr2, log=lambda m: 0)
        self.assertEqual(llamadas2, ["prueba-002-0"])
        self.assertEqual(d["hechos"], 3)

    def test_otro_experimento_no_cuenta_como_hecho(self):
        repo = Repo([info("viejo", lote="prueba", plan_id=self.planes[0].plan_id,
                          experimento_sha256="otro")])
        correr, llamadas = self._correr(repo, ["ok"] * 3)
        CL.generar_lote(self.planes, self.lote, SHA, repo, correr, log=lambda m: 0)
        self.assertEqual(len(llamadas), 3)

    def test_sin_disco_para_y_deja_lote_json(self):
        repo = Repo()
        repo.libre = 1.0
        correr, llamadas = self._correr(repo, [])
        with self.assertRaises(RuntimeError):
            CL.generar_lote(self.planes, self.lote, SHA, repo, correr, log=lambda m: 0)
        self.assertEqual(llamadas, [])
        self.assertEqual(repo.lotes["prueba"]["lote.json"]["hechos"], 0)


if __name__ == "__main__":
    unittest.main()
