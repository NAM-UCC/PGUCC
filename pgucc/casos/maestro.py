"""
Caso de uso: construir maestro.csv de una sesión (una fila por ventana de 2 s
y puerto de borde) a partir de port_stats.jsonl + etiquetas.jsonl. La lógica
está en nucleo/ventanas.py; aquí solo se lee, se llama y se escribe.

Las ventanas cubren [inicio_ts, inicio_ts + duracion_s): lo que pasa durante
el cierre (matar procesos, apagar la red) no entra.
"""

from pgucc.nucleo import ventanas


def construir_maestro(almacen) -> dict:
    sesion = almacen.leer_json("sesion.json")
    plan = almacen.leer_json("plan.json")
    if not sesion.get("inicio_ts"):
        raise ValueError("la sesión no llegó a empezar ({})".format(sesion.get("estado")))
    if not almacen.existe("port_stats.jsonl"):
        raise ValueError("no hay port_stats.jsonl (¿sesión sin captura?)")
    inicio = float(sesion["inicio_ts"])
    fin = min(float(sesion["fin_ts"]), inicio + float(plan["duracion_s"]))
    bordes = {(int(h["dpid"]), int(h["port"])): (nombre, h["iface"])
              for nombre, h in sesion["hosts"].items()}
    filas = ventanas.construir_filas(sesion["session_id"], inicio, fin, bordes,
                                     almacen.leer_jsonl("port_stats.jsonl"),
                                     almacen.leer_jsonl("etiquetas.jsonl"))
    almacen.escribir_csv("maestro.csv", ventanas.CAMPOS, filas)
    return {
        "filas": len(filas),
        "ventanas": len({f["win_inicio"] for f in filas}),
        "puertos": len({f["iface"] for f in filas}),
        "con_ataque": sum(f["label_ataque"] for f in filas),
        "con_victima": sum(f["label_victim"] for f in filas),
        "transiciones": sum(f["transition"] for f in filas),
        "muestreo_malo": sum(1 for f in filas if not f["muestreo_ok"]),
    }
