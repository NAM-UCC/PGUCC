"""
Máquina de estados de etiquetado (pura). Recibe avisos de cuándo arranca,
termina o muere cada proceso del generador y deriva de ahí la etiqueta de cada
host. Entrega SOLO los cambios de estado a la función `escribir` que se le
inyecta (el adaptador decide si van a un .jsonl, a una lista en pruebas, etc.).

Viene de proyecto-grado/generador/etiquetas.py; la lógica no cambia. Lo único
nuevo es que no abre archivos (inversión de dependencias).

Idea central (conteo por referencias): el estado de un host sale de los
procesos activos: los ataques que ÉL lanza (attacker), los que lo tienen de
objetivo (victim) y los legítimos que lanza como cliente (legit). Una víctima
atacada por dos procesos emite un cambio al empezar el primero y otro al
terminar el último.

Prioridad de rol: attacker > victim > legit > rol base del plan. Un host puede
ser legit y víctima a la vez: label_victim=1 y role=victim.

La etiqueta la decide SOLO esto, a partir de los procesos. Nunca se calcula
desde el tráfico medido.
"""

from typing import Callable, Dict, NamedTuple, Optional, Tuple

INICIO_SESION = "inicio_sesion"
INICIO_PROGRAMADO = "inicio_programado"
FIN_PROGRAMADO = "fin_programado"
PROCESO_MURIO = "proceso_murio"
FALLO_ARRANQUE = "fallo_arranque"
FIN_SESION = "fin_sesion"

CAMPOS = ("ts", "host", "role", "label_ataque", "label_victim", "attack_type",
          "traffic_type", "rate_pps", "pid", "evento_id", "motivo")


class Proceso(NamedTuple):
    id: str                       # único en la sesión, p. ej. 'e3:h1'
    kind: str                     # attack | normal | flash_crowd
    sources: Tuple[str, ...]
    targets: Tuple[str, ...]
    evento_id: str
    attack_type: Optional[str] = None
    traffic_type: Optional[str] = None
    rate_pps: Optional[float] = None
    pid: Optional[int] = None


class Etiquetador:
    def __init__(self, roles_base: Dict[str, str], escribir: Callable[[dict], None]):
        self._roles_base = dict(roles_base)
        self._hosts = list(roles_base)
        self._escribir_linea = escribir
        self._activos = {}            # id -> Proceso
        self._emitido = {}            # host -> vista ya escrita
        self._cerrado = False

    def inicio_sesion(self, ts):
        for host in self._hosts:
            vista = self._vista(host)
            self._emitido[host] = vista
            self._escribir(ts, host, vista, None, None, INICIO_SESION)

    def proceso_inicio(self, ts, proc: Proceso):
        self._activos[proc.id] = proc
        self._recalcular(ts, proc, INICIO_PROGRAMADO)

    def proceso_fin(self, ts, proc_id):
        """El plan lo detuvo."""
        self._quitar(ts, proc_id, FIN_PROGRAMADO)

    def proceso_murio(self, ts, proc_id):
        """Murió antes de tiempo."""
        self._quitar(ts, proc_id, PROCESO_MURIO)

    def fallo_arranque(self, ts, proc: Proceso):
        """No arrancó: no cuenta para la etiqueta, pero queda traza explícita
        (única excepción a 'solo cambios')."""
        for host in proc.sources:
            vista = self._vista(host)
            self._emitido[host] = vista
            self._escribir(ts, host, vista, proc.pid, proc.evento_id, FALLO_ARRANQUE)

    def fin_sesion(self, ts):
        """Línea final por host. Idempotente."""
        if self._cerrado:
            return
        for host in self._hosts:
            self._escribir(ts, host, self._vista(host), None, None, FIN_SESION)
        self._cerrado = True

    def activos(self):
        return dict(self._activos)

    # --- interno ---

    def _quitar(self, ts, proc_id, motivo):
        proc = self._activos.pop(proc_id, None)
        if proc is not None:
            self._recalcular(ts, proc, motivo)

    def _recalcular(self, ts, proc, motivo):
        for host in sorted(set(proc.sources) | set(proc.targets)):
            vista = self._vista(host)
            if vista != self._emitido.get(host):
                self._emitido[host] = vista
                self._escribir(ts, host, vista, proc.pid, proc.evento_id, motivo)

    def _vista(self, host):
        """(role, label_ataque, label_victim, attack_type, traffic_type, rate_pps)"""
        activos = list(self._activos.values())
        propios = [p for p in activos if p.kind == "attack" and host in p.sources]
        recibidos = [p for p in activos if p.kind == "attack" and host in p.targets]
        legit = [p for p in activos if p.kind != "attack" and host in p.sources]

        la = 1 if propios else 0
        lv = 1 if recibidos else 0
        if la:
            role = "attacker"
        elif lv:
            role = "victim"
        elif legit:
            role = "legit"
        else:
            role = self._roles_base.get(host, "idle")
        return (role, la, lv,
                propios[-1].attack_type if propios else None,
                legit[-1].traffic_type if legit else None,
                propios[-1].rate_pps if propios else None)

    def _escribir(self, ts, host, vista, pid, evento_id, motivo):
        role, la, lv, at, tt, rate = vista
        self._escribir_linea({
            "ts": round(float(ts), 3), "host": host, "role": role,
            "label_ataque": la, "label_victim": lv, "attack_type": at,
            "traffic_type": tt, "rate_pps": rate, "pid": pid,
            "evento_id": evento_id, "motivo": motivo,
        })
