"""Reloj del sistema y almacén de sesión en disco."""

import csv
import json
import os
import sys
import time


class RelojSistema:
    def ahora(self):
        return time.time()

    def dormir(self, s):
        time.sleep(s)


class AlmacenArchivos:
    """Carpeta de una sesión. El contenedor corre como root; al cerrar, todo
    queda con el dueño de `datos/` (el usuario) para que pueda borrarlo sin sudo."""

    def __init__(self, carpeta, dueno_de=None):
        self.carpeta = carpeta
        self._dueno_de = dueno_de
        self._abiertos = []
        os.makedirs(carpeta, exist_ok=True)

    def ruta(self, nombre):
        return os.path.join(self.carpeta, nombre)

    def escribir_json(self, nombre, datos):
        tmp = self.ruta(nombre) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(datos, f, indent=2, ensure_ascii=False)
        os.replace(tmp, self.ruta(nombre))       # nunca queda a medio escribir

    def existe(self, nombre):
        return os.path.exists(self.ruta(nombre))

    def leer_json(self, nombre):
        with open(self.ruta(nombre)) as f:
            return json.load(f)

    def leer_jsonl(self, nombre):
        """Líneas JSON; ignora una última línea a medio escribir."""
        out = []
        with open(self.ruta(nombre)) as f:
            for linea in f:
                try:
                    out.append(json.loads(linea))
                except ValueError:
                    pass
        return out

    def escribir_csv(self, nombre, campos, filas):
        tmp = self.ruta(nombre) + ".tmp"
        with open(tmp, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(campos))
            w.writeheader()
            w.writerows(filas)
        os.replace(tmp, self.ruta(nombre))

    def jsonl(self, nombre):
        f = open(self.ruta(nombre), "a", buffering=1)
        self._abiertos.append(f)

        def escribir(linea):
            f.write(json.dumps(linea, ensure_ascii=False) + "\n")
        return escribir

    def cerrar(self):
        for f in self._abiertos:
            try:
                f.close()
            except OSError:
                pass
        self._abiertos = []
        if self._dueno_de:
            ceder_propiedad(self.carpeta, self._dueno_de)


def ceder_propiedad(ruta, referencia):
    try:
        st = os.stat(referencia)
        if os.geteuid() != 0 or st.st_uid == 0:
            return
        for raiz, dirs, archivos in os.walk(ruta):
            for n in [raiz] + [os.path.join(raiz, x) for x in dirs + archivos]:
                os.chown(n, st.st_uid, st.st_gid)
        # también las carpetas intermedias creadas por root (lotes/<lote>/sesiones)
        padre = os.path.dirname(os.path.abspath(ruta))
        tope = os.path.abspath(referencia)
        while padre.startswith(tope) and padre != tope:
            os.chown(padre, st.st_uid, st.st_gid)
            padre = os.path.dirname(padre)
    except OSError as e:
        print("[almacen] no se pudo ceder la propiedad de {}: {}".format(ruta, e),
              file=sys.stderr)
