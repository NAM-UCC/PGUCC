"""
Grabador hecho de partes (pcap + señal al colector). Cumple el puerto
`Grabador`: arranca las partes en orden y, si una falla, para las ya
arrancadas y relanza. Al detener las para en orden inverso, junta lo que cada
una informa y escribe captura.json.
"""

import time


class GrabadorCompuesto:
    def __init__(self, partes, almacen, session_id, reloj=time.time):
        self.partes = list(partes)
        self.almacen = almacen
        self.sid = session_id
        self._reloj = reloj
        self._arrancadas = []
        self._inicio = None
        self._error = None
        self._hecho = False

    def iniciar(self):
        self._inicio = self._reloj()
        for p in self.partes:
            try:
                p.iniciar()
            except Exception as e:
                self._error = "{}: {}".format(type(e).__name__, e)
                self.detener()
                raise
            self._arrancadas.append(p)

    def detener(self):
        if self._hecho:
            return
        self._hecho = True
        info = {}
        errores = [self._error] if self._error else []
        for p in reversed(self._arrancadas):
            try:
                info.update(p.detener() or {})
            except Exception as e:  # noqa: BLE001 — las demás partes deben parar igual
                errores.append("{}: {}".format(type(e).__name__, e))
        ok = not errores and all(v.get("ok", False) for v in info.values()) and \
            len(info) > 0
        d = {"session_id": self.sid, "estado": "ok" if ok else "con_problemas",
             "inicio_ts": round(self._inicio or 0.0, 3), "fin_ts": round(self._reloj(), 3)}
        d.update(info)
        if errores:
            d["errores"] = errores
        self.almacen.escribir_json("captura.json", d)
