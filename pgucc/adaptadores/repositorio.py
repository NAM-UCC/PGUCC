"""
Repositorio de sesiones en disco (datos/lotes/<lote>/sesiones/<id>/) y de
datasets (datos/datasets/<nombre>/). Solo lee; lo que se escribe pasa por
AlmacenArchivos para que quede con el dueño del usuario.
"""

import csv
import json
import os
import shutil

from pgucc.adaptadores.sistema import AlmacenArchivos


class RepositorioSesiones:
    def __init__(self, raiz):
        self.raiz = raiz

    def _lotes_dir(self, *partes):
        return os.path.join(self.raiz, "lotes", *partes)

    def sesiones(self, lote):
        d = self._lotes_dir(lote, "sesiones")
        if not os.path.isdir(d):
            return []
        return [os.path.join(d, x) for x in sorted(os.listdir(d))
                if os.path.isdir(os.path.join(d, x))]

    def info(self, carpeta):
        """sesion.json + huella + `validacion` (estado o None) + `carpeta`;
        None si la sesión no tiene sesion.json (murió antes de escribirlo)."""
        try:
            with open(os.path.join(carpeta, "sesion.json")) as f:
                d = json.load(f)
        except (OSError, ValueError):
            return None
        try:
            with open(os.path.join(carpeta, "validacion.json")) as f:
                d["validacion"] = json.load(f).get("estado")
        except (OSError, ValueError):
            d["validacion"] = None
        d["carpeta"] = carpeta
        return d

    def infos(self, lote):
        return [i for i in (self.info(c) for c in self.sesiones(lote)) if i is not None]

    def filas_maestro(self, carpeta):
        with open(os.path.join(carpeta, "maestro.csv"), newline="") as f:
            return list(csv.DictReader(f))

    def almacen_lote(self, lote):
        return AlmacenArchivos(self._lotes_dir(lote), dueno_de=self.raiz)

    def existe_dataset(self, nombre):
        return os.path.exists(os.path.join(self.raiz, "datasets", nombre))

    def almacen_dataset(self, nombre, vaciar=False):
        d = os.path.join(self.raiz, "datasets", nombre)
        if vaciar and os.path.isdir(d):
            shutil.rmtree(d)
        return AlmacenArchivos(d, dueno_de=self.raiz)

    def libre_gb(self):
        st = os.statvfs(self.raiz)
        return st.f_bavail * st.f_frsize / 1e9
