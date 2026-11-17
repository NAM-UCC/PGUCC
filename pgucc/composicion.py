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


PROTOCOLO = os.environ.get("PGUCC_PROTOCOLO", "config/modelado.yaml")


def protocolo(ruta=None):
    return yaml_archivo.cargar_protocolo(ruta or PROTOCOLO)


DEFENSA = os.environ.get("PGUCC_DEFENSA", "config/defensa.yaml")


def defensa(ruta=None):
    from pgucc.nucleo import defensa_config
    return defensa_config.desde_dict(yaml_archivo.leer(ruta or DEFENSA))


def carpeta_defensa(dataset):
    return os.path.join(DATOS, "modelos", dataset, "defensa")


DECISIONES = os.environ.get("PGUCC_DECISIONES", "config/decisiones_modelado.yaml")


def decisiones(ruta=None):
    return yaml_archivo.cargar_decisiones(ruta or DECISIONES)


DATOS = os.environ.get("PGUCC_DATOS", "datos")


def carpeta_dataset(nombre):
    return os.path.join(DATOS, "datasets", nombre)


def carpeta_modelos(dataset):
    return os.path.join(DATOS, "modelos", dataset)


def carpeta_sesion(lote, sid):
    return os.path.join(DATOS, "lotes", lote, "sesiones", sid)


def piezas_sesion(lote, sid, usar_captura=False, red_=None, topo=None, duracion_s=None,
                  defensa=None):
    """Todo lo que necesita casos.sesion.ejecutar_sesion, ya armado."""
    from pgucc.adaptadores.lanzador_mininet import LanzadorMininet
    from pgucc.adaptadores.sistema import AlmacenArchivos, RelojSistema
    r = red_ or red()
    carpeta = carpeta_sesion(lote, sid)
    almacen = AlmacenArchivos(carpeta, dueno_de=DATOS)
    return {
        "red": r,
        "lanzador": LanzadorMininet(r),
        "grabador": grabador(carpeta, sid, almacen, topo or topologia(), duracion_s, defensa)
        if usar_captura else _grabador_nulo(),
        "almacen": almacen,
        "reloj": RelojSistema(),
    }


def grabador(carpeta, sid, almacen, topo, duracion_s, defensa=None):
    """pcap de los 12 bordes + señal al colector Ryu (port stats)."""
    from pgucc.adaptadores.grabador_compuesto import GrabadorCompuesto
    from pgucc.adaptadores.senal_archivo import SenalColectorArchivo
    from pgucc.adaptadores.tcpdump import CapturaTcpdump
    if duracion_s is None:
        raise ValueError("la captura necesita la duración de la sesión")
    bordes = {k: h.iface for k, h in topo.bordes().items()}
    return GrabadorCompuesto([
        CapturaTcpdump(carpeta, sorted(bordes.values())),
        SenalColectorArchivo(DATOS, carpeta, sid, bordes, duracion_s, defensa=defensa),
    ], almacen, sid)


def _grabador_nulo():
    from pgucc.adaptadores.grabador_nulo import GrabadorNulo
    return GrabadorNulo()


def almacen_sesion(carpeta):
    """Almacén de una sesión ya grabada (para maestro y validación)."""
    from pgucc.adaptadores.sistema import AlmacenArchivos
    return AlmacenArchivos(carpeta, dueno_de=DATOS)


def lector_pcap():
    from pgucc.adaptadores.pcap_dpkt import LectorPcapDpkt
    return LectorPcapDpkt()


def repositorio():
    from pgucc.adaptadores.repositorio import RepositorioSesiones
    return RepositorioSesiones(DATOS)
