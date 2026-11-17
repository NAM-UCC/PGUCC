"""Reglas de dependencia (docs/ARQUITECTURA.md), verificadas leyendo el código."""

import ast
import os
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAQ = os.path.join(RAIZ, "pgucc")

# Biblioteca estándar que el núcleo puede usar.
STDLIB = {"ipaddress", "typing", "hashlib", "json", "random", "math", "collections",
          "itertools", "functools", "dataclasses", "re", "struct"}


def _imports(ruta):
    with open(ruta) as f:
        arbol = ast.parse(f.read())
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Import):
            for a in nodo.names:
                yield a.name
        elif isinstance(nodo, ast.ImportFrom) and nodo.level == 0:
            yield nodo.module


def _modulos(carpeta):
    for nombre in sorted(os.listdir(carpeta)):
        if nombre.endswith(".py"):
            yield os.path.join(carpeta, nombre)


class TestCapas(unittest.TestCase):
    def test_defensa_sin_pandas_ni_torch(self):
        # pgucc/defensa corre en el controller: no hay pandas ni PyTorch.
        for ruta in _modulos(os.path.join(PAQ, "defensa")):
            for mod in _imports(ruta):
                self.assertNotIn(mod.split(".")[0], ("pandas", "torch", "mininet", "yaml"), ruta)

    def test_torch_solo_en_lstm(self):
        # PyTorch no existe en el trainer ni en el controller: solo pgucc/lstm puede usarlo.
        for carpeta in ("nucleo", "modelado", "casos", "adaptadores", "ryu_apps"):
            for ruta in _modulos(os.path.join(PAQ, carpeta)):
                for mod in _imports(ruta):
                    self.assertNotEqual(mod.split(".")[0], "torch", ruta)

    def test_nucleo_solo_stdlib_y_nucleo(self):
        for ruta in _modulos(os.path.join(PAQ, "nucleo")):
            for mod in _imports(ruta):
                raiz = mod.split(".")[0]
                ok = raiz in STDLIB or mod.startswith("pgucc.nucleo")
                self.assertTrue(ok, "{} importa {}".format(os.path.basename(ruta), mod))

    def test_casos_no_importan_adaptadores(self):
        carpeta = os.path.join(PAQ, "casos")
        for ruta in _modulos(carpeta):
            for mod in _imports(ruta):
                self.assertFalse(mod.startswith("pgucc.adaptadores") or mod.split(".")[0]
                                 in ("mininet", "ryu", "yaml", "dpkt"),
                                 "{} importa {}".format(os.path.basename(ruta), mod))

    def test_modelado_no_conoce_la_red(self):
        for ruta in list(_modulos(os.path.join(PAQ, "modelado"))) + list(_modulos(os.path.join(PAQ, "lstm"))):
            for mod in _imports(ruta):
                self.assertFalse(mod.startswith(("pgucc.adaptadores", "pgucc.casos"))
                                 or mod.split(".")[0] in ("mininet", "ryu", "yaml", "dpkt"),
                                 "{} importa {}".format(os.path.basename(ruta), mod))
