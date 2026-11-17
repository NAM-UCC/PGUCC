"""
Motor de decisiones del defensor (Parte 3). Puro: recibe, por ventana y host,
qué vistas están en alarma, y devuelve eventos. No toca la red ni carga
modelos; el defensor (app Ryu) o la reproducción sin VM aplican los eventos.

Viene de proyecto-grado/defensa/motor.py, con dos cambios: los detectores
quedan fuera (el motor recibe las alarmas ya calculadas) y la "lista blanca"
pasa a ser la lista de SERVIDORES PROTEGIDOS de la sesión.

Reglas:
1. Racha: una vista confirma cuando hay `confirmar` ventanas SEGUIDAS en
   alarma sobre el mismo host. Una ventana sin alarma corta la racha.
2. Al confirmar se bloquean los protocolos de esa vista durante `duracion_s`.
3. Mientras el bloqueo está vigente no se repite. Al vencer, si la racha sigue
   o vuelve a confirmarse, es reincidencia: dura el doble (hasta el máximo).
4. Prioridad: las vistas se evalúan en el orden de la configuración, y una vista
   no bloquea lo que un bloqueo vigente del mismo host ya cubre ("ip" cubre todo).
5. Protegidos: confirman y avisan (evento `protegido`), pero nunca se bloquean.
   El aviso se da una vez por racha.
6. Modo observar: todo igual, pero los bloqueos llevan `aplicar = False`.
"""

from typing import Dict, Iterable, List, Optional

from pgucc.nucleo.defensa_config import Defensa


def _cubre(protocolos_vigentes, protocolos):
    return "ip" in protocolos_vigentes or set(protocolos) <= set(protocolos_vigentes)


class Motor:
    def __init__(self, defensa: Defensa, protegidos: Iterable[str] = ()):
        self.d = defensa
        self.protegidos = set(protegidos)
        self._racha = {}          # (host, vista) -> ventanas seguidas en alarma
        self._hasta = {}          # (host, vista) -> fin del bloqueo vigente
        self._veces = {}          # (host, vista) -> bloqueos hechos (reincidencia)
        self._avisado = set()     # (host, vista) protegidos ya avisados en esta racha

    def procesar(self, host: str, alarmas: Dict[str, bool], ts: float,
                 puntajes: Optional[Dict[str, float]] = None) -> List[dict]:
        """Una ventana de `host` en el instante `ts`. `alarmas` = {vista: bool}
        (las vistas que falten cuentan como sin alarma). Devuelve eventos."""
        eventos = []
        for vista, pol in self.d.vistas.items():
            clave = (host, vista)
            if not alarmas.get(vista, False):
                self._racha[clave] = 0
                self._avisado.discard(clave)
                continue
            racha = self._racha.get(clave, 0) + 1
            self._racha[clave] = racha
            ev = {"evento": "alerta", "ts": ts, "host": host, "vista": vista, "racha": racha}
            if puntajes and vista in puntajes:
                ev["puntaje"] = puntajes[vista]
            eventos.append(ev)
            if racha < pol.confirmar:
                continue
            if host in self.protegidos:
                if clave not in self._avisado:
                    self._avisado.add(clave)
                    eventos.append({"evento": "protegido", "ts": ts, "host": host, "vista": vista,
                                    "racha": racha, "protocolos": list(pol.bloquear),
                                    "motivo": "servidor protegido: no se bloquea"})
                continue
            if ts < self._hasta.get(clave, 0.0):
                continue
            cubre = self._cubierto_por(host, pol.bloquear, ts)
            if cubre:
                ev["cubierto_por"] = cubre
                continue
            eventos.append(self._bloqueo(host, vista, pol, ts, racha))
        return eventos

    def _cubierto_por(self, host, protocolos, ts):
        vigentes = {v: self.d.vistas[v].bloquear for (h, v), hasta in self._hasta.items()
                    if h == host and hasta > ts}
        todos = {p for ps in vigentes.values() for p in ps}
        return sorted(vigentes) if vigentes and _cubre(todos, protocolos) else []

    def _bloqueo(self, host, vista, pol, ts, racha):
        clave = (host, vista)
        veces = self._veces.get(clave, 0)
        duracion = min(pol.duracion_s * (2 ** veces), self.d.duracion_max_s)
        self._veces[clave] = veces + 1
        self._hasta[clave] = ts + duracion
        return {"evento": "bloqueo", "ts": ts, "host": host, "vista": vista,
                "protocolos": list(pol.bloquear), "duracion_s": duracion, "hasta": ts + duracion,
                "reincidencia": veces, "modo": self.d.modo, "aplicar": self.d.modo == "bloquear",
                "motivo": "{} ventanas seguidas en alarma".format(racha)}

    def bloqueados(self, ts: float) -> Dict[tuple, float]:
        """Bloqueos vigentes en `ts`: {(host, vista): hasta}."""
        return {k: h for k, h in self._hasta.items() if h > ts}
