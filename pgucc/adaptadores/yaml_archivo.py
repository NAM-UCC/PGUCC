"""Lectura de archivos YAML y de la topología desde disco."""

import yaml

from pgucc.nucleo import topologia


def leer(ruta):
    with open(ruta) as f:
        return yaml.safe_load(f)


def escribir(ruta, datos, encabezado=""):
    with open(ruta, "w") as f:
        if encabezado:
            f.write(encabezado.rstrip("\n") + "\n")
        yaml.safe_dump(datos, f, sort_keys=False, allow_unicode=True)


def cargar_topologia(ruta):
    return topologia.desde_dict(leer(ruta))
