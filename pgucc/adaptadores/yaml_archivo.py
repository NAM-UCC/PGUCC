"""Lectura de archivos YAML y de la topología desde disco."""

import hashlib

import yaml

from pgucc.nucleo import experimento, protocolo, topologia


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


def cargar_experimento(ruta):
    """Experimento validado; el sha256 es el del archivo tal cual (trazabilidad)."""
    with open(ruta, "rb") as f:
        crudo = f.read()
    return experimento.desde_dict(yaml.safe_load(crudo), hashlib.sha256(crudo).hexdigest())


def cargar_protocolo(ruta):
    """Protocolo de la Parte 2 validado, con el sha256 del archivo."""
    with open(ruta, "rb") as f:
        crudo = f.read()
    return protocolo.desde_dict(yaml.safe_load(crudo), hashlib.sha256(crudo).hexdigest())


def cargar_decisiones(ruta):
    """Excepciones declaradas al ganador de la regla (vacío si no existe el archivo)."""
    import os
    if not os.path.exists(ruta):
        return {}
    with open(ruta) as f:
        return protocolo.decisiones_desde_dict(yaml.safe_load(f))
