"""
Modo observar SIN VM: los port stats grabados de una sesión pasan por el MISMO
camino que el defensor en vivo (ventanas_vivo → detectores → motor). Sirve
para medir el defensor sobre sesiones ya grabadas y para comprobar que el
defensor en vivo decidió lo mismo (3.3).

Las muestras se procesan por respuesta del switch (mismo dpid y ts), en orden
de tiempo, como llegan al controlador.
"""

from itertools import groupby

from pgucc.defensa.ventanas_vivo import Ventanas


def decidir(filas, detectores, motor):
    """Un ciclo: filas = [(host, ts, feats)]. Devuelve los eventos del motor y
    un registro por ventana (puntajes y alarmas por vista)."""
    if not filas:
        return [], []
    puntajes = {v: d.puntuar(filas) for v, d in detectores.items()}
    eventos, registro = [], []
    for i, (host, ts, _) in enumerate(filas):
        p = {v: puntajes[v][i] for v in detectores}
        al = {v: p[v] >= detectores[v].umbral for v in detectores}
        registro.append({"ts": ts, "host": host, "puntajes": p, "alarmas": [v for v in al if al[v]]})
        eventos += motor.procesar(host, al, ts, p)
    return eventos, registro


def reproducir(muestras, detectores, motor):
    """muestras = líneas de port_stats.jsonl. Devuelve (eventos, registro)."""
    ventanas = Ventanas()
    eventos, registro = [], []
    orden = sorted(muestras, key=lambda m: (m["ts"], m["dpid"], m["port"]))
    for _, grupo in groupby(orden, key=lambda m: (m["ts"], m["dpid"])):
        filas = [f for f in (ventanas.alimentar(m) for m in grupo) if f]
        ev, reg = decidir(filas, detectores, motor)
        eventos += ev
        registro += reg
    return eventos, registro
