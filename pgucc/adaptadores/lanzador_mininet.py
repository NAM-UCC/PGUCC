"""
Adaptador `Lanzador` sobre los hosts de Mininet.

Cada comando va envuelto así:
    exec timeout -k 2 <max_s> <cmd> >/dev/null 2>&1
- `exec`: el pid que vemos ES el de `timeout`, así matarlo detiene la herramienta
  (sin un bash intermedio que la deje huérfana).
- `timeout`: red de seguridad si el ejecutor muere.
- Salida descartada: nadie lee la tubería; si se llena (hping3, http.server)
  el proceso se bloquea y deja de enviar (bug de proyecto-grado).
"""

import os
import signal
import subprocess
import time

from pgucc.nucleo import catalogo

TIMEOUT_KILL_S = 2


class ProcesoMininet:
    def __init__(self, popen):
        self._p = popen
        self.pid = popen.pid

    def poll(self):
        return self._p.poll()

    def matar(self):
        """SIGTERM al GRUPO entero y, si en 1 s no termina, SIGKILL al grupo.
        `timeout` es líder de su propio grupo (setpgid), así caen también los
        hijos (curl, sleep del bucle http) y no queda tráfico huérfano después
        de que la etiqueta dice que terminó."""
        if self._p.poll() is not None:
            self._p.wait()
            return
        for sig, espera in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 2.0)):
            try:
                os.killpg(self.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            fin = time.time() + espera
            while time.time() < fin:
                if self._p.poll() is not None:
                    return
                time.sleep(0.02)


class LanzadorMininet:
    def __init__(self, red):
        self.red = red

    def lanzar(self, host, cmd, max_s):
        envuelto = "exec timeout -k {} {} {} >/dev/null 2>&1".format(
            TIMEOUT_KILL_S, int(round(max_s)) + 1, cmd)
        return ProcesoMininet(self.red.nodo(host).popen(
            envuelto, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def limpiar(self, hosts):
        pkill = "; ".join("pkill -9 {} 2>/dev/null".format(p) for p in catalogo.PROCESOS)
        for h in hosts:
            try:
                self.red.nodo(h).cmd(pkill)
            except Exception:  # noqa: BLE001
                pass
