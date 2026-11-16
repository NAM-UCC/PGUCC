"""
Caso de uso: validar una sesión contra sus pcap y escribir validacion.json.
Las reglas están en nucleo/validacion.py. Solo se leen los pcap de los hosts
con rol attacker (lo que ENVÍAN), que es donde se mide `pps_real`.
"""

from pgucc.nucleo import validacion


def validar_sesion(almacen, lector) -> dict:
    sesion = almacen.leer_json("sesion.json")
    plan = almacen.leer_json("plan.json")
    captura = almacen.leer_json("captura.json") if almacen.existe("captura.json") else None
    etiquetas = almacen.leer_jsonl("etiquetas.jsonl")
    enviados, faltan = {}, []
    for host, rol in sorted(plan["roles"].items()):
        if rol != "attacker":
            continue
        h = sesion["hosts"][host]
        nombre = "pcap/{}.pcap".format(h["iface"])
        if almacen.existe(nombre):
            enviados[host] = lector.enviados(almacen.ruta(nombre), h["mac"])
        else:
            faltan.append(nombre)
    v = validacion.validar(sesion, plan, captura, etiquetas, enviados)
    if faltan:
        v["motivos"].append("faltan_pcap:" + ",".join(faltan))
        v["estado"] = "rechazada"
    almacen.escribir_json("validacion.json", v)
    return v
