"""
Vigilante de la VM. VirtualBox a veces deja a la VM sin CPU varios segundos
(soft lockup / RCU stall; proyecto-grado, sesión 42-008: 306 s congelada).
Durante ese tiempo nadie lanza ni detiene procesos a su hora y los contadores
no se muestrean, así que la sesión ya no dice lo que el plan dice.

El ejecutor duerme `periodo` segundos en cada vuelta; si se despierta mucho
más tarde, eso es lag. Si el lag máximo supera `umbral_s`, la sesión queda
`anomala` y la fusión la rechaza.
"""

UMBRAL_LAG_S = 3.0


class Vigilante:
    def __init__(self, umbral_s: float = UMBRAL_LAG_S):
        self.umbral_s = umbral_s
        self.lag_max_s = 0.0
        self.eventos = []           # [(ts, lag_s)] por encima del umbral

    def registrar(self, ts_antes: float, ts_despues: float, dormido_s: float) -> float:
        lag = max(0.0, (ts_despues - ts_antes) - dormido_s)
        self.lag_max_s = max(self.lag_max_s, lag)
        if lag > self.umbral_s:
            self.eventos.append((round(ts_despues, 3), round(lag, 3)))
        return lag

    @property
    def anomala(self) -> bool:
        return self.lag_max_s > self.umbral_s
