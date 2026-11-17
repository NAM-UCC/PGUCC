"""
Señal al colector Ryu por archivo (contenedor mininet).

iniciar(): escribe datos/sesion_activa.json (atómico) y ESPERA a ver en
port_stats.jsonl una muestra de cada puerto de borde (máx. 5 s). Si no llega,
el colector no está corriendo o no ve la red: RuntimeError y la sesión no
arranca (mejor eso que una sesión sin features).

detener(): espera una muestra posterior al fin (para la última ventana), borra
la señal (solo si sigue siendo la nuestra), espera a que el
colector suelte el archivo y revisa el muestreo (criterio de 1.4).
"""

import json
import os
import time

from pgucc.adaptadores.sistema import ceder_propiedad
from pgucc.nucleo import captura as C

ESPERA_PRIMERA_S = 5.0
MARGEN_EXPIRA_S = 120.0
ESPERA_CIERRE_S = 0.5
ESPERA_ULTIMA_S = 3.0       # una muestra más allá del fin, para la última ventana


class SenalColectorArchivo:
    def __init__(self, raiz_datos, carpeta, session_id, bordes, duracion_s,
                 espera_primera_s=ESPERA_PRIMERA_S, reloj=time.time, dormir=time.sleep,
                 defensa=None):
        """`bordes` = {(dpid, port): iface}."""
        self.raiz = raiz_datos
        self.carpeta = carpeta
        self.sid = session_id
        self.bordes = dict(bordes)
        self.duracion_s = duracion_s
        self.espera_primera_s = espera_primera_s
        self._reloj, self._dormir = reloj, dormir
        self.ruta_senal = os.path.join(raiz_datos, C.ARCHIVO_SENAL)
        self.ruta_stats = os.path.join(carpeta, C.ARCHIVO_STATS)
        self._inicio = None
        self._resumen = None
        self.defensa = defensa

    def iniciar(self):
        rel = os.path.relpath(os.path.abspath(self.carpeta), os.path.abspath(self.raiz))
        ahora = self._reloj()
        s = C.senal(self.sid, rel, ahora, ahora + self.duracion_s + MARGEN_EXPIRA_S,
                    defensa=self.defensa)
        # El colector corre SIN root (uid de auser = el del usuario) y este
        # proceso es root: se crea el archivo y se cede al dueño de datos/.
        os.makedirs(self.carpeta, exist_ok=True)
        open(self.ruta_stats, "a").close()
        ceder_propiedad(self.carpeta, self.raiz)
        tmp = self.ruta_senal + ".tmp"
        with open(tmp, "w") as f:
            json.dump(s, f)
        os.replace(tmp, self.ruta_senal)
        self._inicio = ahora
        fin = ahora + self.espera_primera_s
        vistos = set()
        while self._reloj() < fin:
            vistos = {(x["dpid"], x["port"]) for x in self._lineas()}
            if set(self.bordes) <= vistos:
                return
            self._dormir(0.1)
        faltan = sorted(self.bordes[k] for k in set(self.bordes) - vistos)
        self.detener()
        raise RuntimeError(
            "el colector Ryu no escribió muestras en {:.0f} s (faltan {}): ¿corre "
            "pgucc.ryu_apps.colector en el controller?".format(self.espera_primera_s, faltan))

    def detener(self):
        if self._resumen is not None:
            return self._resumen
        self._esperar_ultima()
        try:
            with open(self.ruta_senal) as f:
                nuestra = json.load(f).get("session_id") == self.sid
        except (OSError, ValueError):
            nuestra = False
        if nuestra:
            os.remove(self.ruta_senal)
        self._dormir(ESPERA_CIERRE_S)
        lineas = self._lineas()
        r = C.revisar_muestreo(lineas, self.bordes, desde=self._inicio)
        r["lineas"] = len(lineas)
        self._resumen = {"port_stats": r}
        return self._resumen

    def _esperar_ultima(self):
        """Sin una muestra POSTERIOR al fin no se puede interpolar la última
        ventana (pasaba en ~1 de 6 sesiones: 149 ventanas en vez de 150)."""
        if self._inicio is None:
            return
        corte = self._reloj()
        fin = corte + ESPERA_ULTIMA_S
        while self._reloj() < fin:
            tras = {(x["dpid"], x["port"]) for x in self._lineas() if x["ts"] >= corte}
            if set(self.bordes) <= tras:
                return
            self._dormir(0.1)

    def _lineas(self):
        out = []
        try:
            with open(self.ruta_stats) as f:
                for linea in f:
                    try:
                        out.append(json.loads(linea))
                    except ValueError:
                        pass            # última línea a medio escribir
        except OSError:
            pass
        return out
