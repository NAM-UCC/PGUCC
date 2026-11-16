"""
Captura pcap de los puertos de borde con tcpdump (contenedor mininet).

Un tcpdump por interfaz del switch (s21-eth3 …), en el espacio de red raíz,
donde viven las interfaces de OVS. Decisiones:
- snaplen 96 (contrato): solo cabeceras.
- Sin -U: con -U escribe paquete a paquete y en un flood eso carga la VM. Al
  recibir SIGTERM tcpdump vacía el búfer igual.
- -B 4096 (KiB de búfer del kernel) para que un flood no provoque descartes.
- -Z root: tcpdump de Ubuntu cambia al usuario `tcpdump` y luego no puede
  escribir en datos/.
- stderr va a pcap/<iface>.log: ahí dice "listening on" (arrancó) y, al
  salir, cuántos paquetes capturó y cuántos descartó el kernel.
"""

import os
import signal
import subprocess
import time

from pgucc.nucleo import captura as C

SNAPLEN = 96
BUFER_KIB = 4096
ESPERA_ARRANQUE_S = 3.0
ESPERA_CIERRE_S = 3.0


class CapturaTcpdump:
    def __init__(self, carpeta, ifaces):
        self.carpeta = os.path.join(carpeta, "pcap")
        self.ifaces = list(ifaces)
        self._procs = {}
        self._resumen = None

    def _log(self, iface):
        return os.path.join(self.carpeta, iface + ".log")

    def iniciar(self):
        os.makedirs(self.carpeta, exist_ok=True)
        for iface in self.ifaces:
            cmd = ["tcpdump", "-i", iface, "-n", "-s", str(SNAPLEN), "-B", str(BUFER_KIB),
                   "-Z", "root", "-w", os.path.join(self.carpeta, iface + ".pcap")]
            with open(self._log(iface), "w") as err:
                self._procs[iface] = subprocess.Popen(
                    cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        fin = time.time() + ESPERA_ARRANQUE_S
        faltan = list(self.ifaces)
        while faltan and time.time() < fin:
            faltan = [i for i in faltan if not self._escuchando(i)]
            muertos = [i for i in faltan if self._procs[i].poll() is not None]
            if muertos:
                break
            time.sleep(0.05)
        if faltan:
            detalle = {i: _leer(self._log(i)).strip()[-200:] for i in faltan}
            self.detener()
            raise RuntimeError("tcpdump no arrancó en {}: {}".format(faltan, detalle))

    def _escuchando(self, iface):
        return "listening on" in _leer(self._log(iface))

    def detener(self):
        if self._resumen is not None:
            return self._resumen
        for p in self._procs.values():
            _senal(p, signal.SIGTERM)
        fin = time.time() + ESPERA_CIERRE_S
        while time.time() < fin and any(p.poll() is None for p in self._procs.values()):
            time.sleep(0.05)
        for p in self._procs.values():
            if p.poll() is None:
                _senal(p, signal.SIGKILL)
                p.wait()
        por_iface = {}
        for iface in self.ifaces:
            r = C.resumen_tcpdump(_leer(self._log(iface)))
            ruta = os.path.join(self.carpeta, iface + ".pcap")
            r["bytes_pcap"] = os.path.getsize(ruta) if os.path.exists(ruta) else 0
            por_iface[iface] = r
        cerrados = all(r["capturados"] is not None for r in por_iface.values())
        descartes = sum(r["descartados_kernel"] or 0 for r in por_iface.values())
        self._resumen = {"pcap": {"ok": bool(self._procs) and cerrados,
                                  "descartados_kernel": descartes,
                                  "interfaces": por_iface}}
        return self._resumen


def _senal(p, sig):
    try:
        p.send_signal(sig)
    except (ProcessLookupError, OSError):
        pass


def _leer(ruta):
    try:
        with open(ruta, errors="replace") as f:
            return f.read()
    except OSError:
        return ""
