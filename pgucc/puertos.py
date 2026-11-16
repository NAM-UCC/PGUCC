"""
Puertos: las interfaces que el núcleo y los casos de uso esperan del mundo
exterior. Los adaptadores las implementan; solo `composicion.py` decide cuál.
Son pequeñas a propósito (principio de segregación de interfaces).
"""

from typing import Any, Protocol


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
