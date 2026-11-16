"""Grabador que no graba: para correr sesiones sin captura (incremento 1.3,
pruebas). Misma interfaz que el real (sustitución de Liskov)."""


class GrabadorNulo:
    def __init__(self, *_, **__):
        self.iniciado = False
        self.detenido = False

    def iniciar(self):
        self.iniciado = True

    def detener(self):
        self.detenido = True
