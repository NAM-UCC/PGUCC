"""
Raíz de composición: el ÚNICO lugar que elige implementaciones concretas de los
puertos (inversión de dependencias). Los casos de uso reciben lo que se arma
aquí; los imports pesados (mininet) se hacen dentro de cada función para que
este módulo cargue en cualquier contenedor.
"""

import os

from pgucc.adaptadores import yaml_archivo

TOPOLOGIA = os.environ.get("PGUCC_TOPOLOGIA", "red/topologia_12.yaml")
EXPERIMENTO = os.environ.get("PGUCC_EXPERIMENTO", "config/experimento.yaml")
CONTROLADOR = os.environ.get("PGUCC_CONTROLADOR", "controller")


def topologia(ruta=None):
    return yaml_archivo.cargar_topologia(ruta or TOPOLOGIA)


def red(ruta_topologia=None, controlador=None):
    from pgucc.adaptadores.mininet_red import RedMininet
    return RedMininet(topologia(ruta_topologia), controlador or CONTROLADOR)


def experimento(ruta=None):
    return yaml_archivo.cargar_experimento(ruta or EXPERIMENTO)


DATOS = os.environ.get("PGUCC_DATOS", "datos")


def carpeta_sesion(lote, sid):
    return os.path.join(DATOS, "lotes", lote, "sesiones", sid)


def piezas_sesion(lote, sid, usar_captura=False, red_=None):
    """Todo lo que necesita casos.sesion.ejecutar_sesion, ya armado."""
    from pgucc.adaptadores.grabador_nulo import GrabadorNulo
    from pgucc.adaptadores.lanzador_mininet import LanzadorMininet
    from pgucc.adaptadores.sistema import AlmacenArchivos, RelojSistema
    r = red_ or red()
    if usar_captura:
        raise NotImplementedError("la captura llega en el incremento 1.4")
    return {
        "red": r,
        "lanzador": LanzadorMininet(r),
        "grabador": GrabadorNulo(),
        "almacen": AlmacenArchivos(carpeta_sesion(lote, sid), dueno_de=DATOS),
        "reloj": RelojSistema(),
    }
