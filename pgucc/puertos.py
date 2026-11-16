"""
Puertos: las interfaces que el núcleo y los casos de uso esperan del mundo
exterior. Los adaptadores las implementan; solo `composicion.py` decide cuál.
Son pequeñas a propósito (principio de segregación de interfaces).
"""

from typing import Any, Callable, Iterable, Optional, Protocol


class Red(Protocol):
    """La red emulada en marcha."""

    def iniciar(self) -> None:
        """Construye y arranca la red; vuelve cuando los switches están conectados
        al controlador. Lanza RuntimeError si no lo logra."""

    def detener(self) -> None:
        """Apaga la red. Idempotente."""

    def nodo(self, nombre: str) -> Any:
        """Host de la red en el que se pueden ejecutar comandos."""

    def pingall(self) -> float:
        """Prueba conectividad entre todos los hosts; devuelve el % de pérdida."""


class Proceso(Protocol):
    """Un proceso lanzado en un host."""
    pid: int

    def poll(self) -> Optional[int]:
        """None si sigue vivo; si terminó, su código de salida."""

    def matar(self) -> None:
        """SIGTERM y, si no basta, SIGKILL. Idempotente."""


class Lanzador(Protocol):
    """Ejecuta comandos en los hosts de la red."""

    def lanzar(self, host: str, cmd: str, max_s: float) -> Proceso:
        """Arranca `cmd` en `host`; muere solo pasados `max_s` segundos (red de
        seguridad) aunque nadie lo detenga."""

    def limpiar(self, hosts: Iterable[str]) -> None:
        """Mata cualquier resto de herramientas de tráfico en esos hosts."""


class Reloj(Protocol):
    def ahora(self) -> float:
        """time.time() (los contenedores comparten reloj)."""

    def dormir(self, s: float) -> None: ...


class Grabador(Protocol):
    """Graba el tráfico de la sesión (pcap + port stats)."""

    def iniciar(self) -> None:
        """Vuelve cuando todo graba; RuntimeError si algo no arrancó."""

    def detener(self) -> None:
        """Cierra limpio. Idempotente; se llama también ante error o Ctrl+C."""


class AlmacenSesion(Protocol):
    """Dónde quedan los archivos de una sesión."""
    carpeta: str

    def escribir_json(self, nombre: str, datos: dict) -> None: ...

    def jsonl(self, nombre: str) -> Callable[[dict], None]:
        """Función que agrega una línea JSON (con flush) al archivo `nombre`."""

    def cerrar(self) -> None:
        """Cierra archivos abiertos y deja todo con el dueño del usuario."""

    def ruta(self, nombre: str) -> str: ...

    def existe(self, nombre: str) -> bool: ...

    def leer_json(self, nombre: str) -> dict: ...

    def leer_jsonl(self, nombre: str) -> list: ...

    def escribir_csv(self, nombre: str, campos: Iterable[str], filas: Iterable[dict]) -> None: ...


class LectorPcap(Protocol):
    def enviados(self, ruta: str, mac: str) -> list:
        """`nucleo.validacion.Paquete` IPv4 del pcap con MAC de origen `mac`."""
