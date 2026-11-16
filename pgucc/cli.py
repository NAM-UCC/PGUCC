"""
Línea de comandos: `pgucc <comando>` (dentro del contenedor mininet).

    pgucc red --pingall          verifica la red y sale (código 0 si 0 % pérdida)
    pgucc red                    abre la CLI de Mininet
    pgucc planear [--lote X]     planes de los lotes, sin red (cobertura, ataques)
    pgucc sesion --lote L --idx N [--sin-captura] [--recortar S]
    pgucc revisar-captura <carpeta>   muestreo de port stats y pcap de una sesión
    pgucc procesar <carpeta>...       maestro.csv + validacion.json (se hace solo al final de cada sesión)
    pgucc topologia generar ...  escribe un YAML spine-leaf
"""

import argparse
import sys

from pgucc import composicion


def _red(args):
    from mininet.log import setLogLevel
    setLogLevel("info")
    with composicion.red(args.topologia, args.controlador) as red:
        if args.pingall:
            perdida = red.pingall()
            print("pingall: {:.1f} % de pérdida".format(perdida))
            return 0 if perdida == 0 else 1
        red.cli()
    return 0


def _topologia_generar(args):
    from pgucc.adaptadores import yaml_archivo
    from pgucc.nucleo import topologia
    t = topologia.spine_leaf(args.spines, args.leaves, args.hosts_por_leaf)
    yaml_archivo.escribir(args.salida, topologia.a_dict(t), encabezado=(
        "# Generado con: pgucc topologia generar --spines {} --leaves {} --hosts-por-leaf {}\n"
        "# No editar a mano.".format(args.spines, args.leaves, args.hosts_por_leaf)))
    print("{}: {} switches, {} hosts".format(args.salida, len(t.switches), len(t.hosts)))
    return 0


def _planear(args):
    """Planes de los lotes, sin tocar la red: cobertura y resumen por sesión."""
    import json
    import os

    from pgucc.nucleo import huella, plan
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    lotes = [args.lote] if args.lote else list(exp.lotes)
    huellas = {}
    for nombre in lotes:
        planes = plan.plan_lote(exp, topo, nombre)
        huellas[nombre] = [huella.huella(p) for p in planes]
        cob = plan.cobertura(planes)
        print("== lote {} ({} sesiones, {} s c/u)".format(nombre, len(planes), exp.duracion_s))
        print("   cobertura (sesiones por tipo): " +
              ", ".join("{}={}".format(t, cob.get(t, 0)) for t in exp.tipos_ataque))
        for p in planes:
            ats = " ".join("{}@{:.0f}-{:.0f}s".format(e.attack_type, e.inicio_s, e.fin_s)
                           for e in p.ataques()) or "(sin ataque)"
            fc = " +flash_crowd" if any(e.kind == plan.FLASH_CROWD for e in p.eventos) else ""
            print("   {}  {}{}".format(p.plan_id, ats, fc))
        if args.guardar:
            carpeta = os.path.join(args.guardar, nombre)
            os.makedirs(carpeta, exist_ok=True)
            for p, h in zip(planes, huellas[nombre]):
                with open(os.path.join(carpeta, p.plan_id + ".json"), "w") as f:
                    json.dump(dict(p.a_dict(), huella=h), f, indent=2)
            print("   planes guardados en " + carpeta)
    cruzadas = huella.compartidas(huellas)
    print("huellas compartidas entre lotes: {}".format(len(cruzadas)))
    return 1 if cruzadas else 0


def _sesion(args):
    """Corre UNA sesión de un lote (con pcap + port stats salvo --sin-captura)."""
    from mininet.log import setLogLevel

    from pgucc.casos import sesion
    from pgucc.nucleo import plan
    setLogLevel("warning")
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    p = plan.plan_lote(exp, topo, args.lote)[args.idx]
    origen = "automatico"
    if args.recortar:
        p = plan.recortar(p, args.recortar)
        origen = "recortada"            # la fusión la rechaza
    sid = sesion.session_id(p, __import__("time").time())
    piezas = composicion.piezas_sesion(args.lote, sid, usar_captura=not args.sin_captura,
                                       topo=topo, duracion_s=p.duracion_s)
    print("sesión {} ({} s, {} eventos, {} ataques) ...".format(
        sid, p.duracion_s, len(p.eventos), len(p.ataques())), flush=True)
    r = sesion.ejecutar_sesion(p, topo, meta={"session_id": sid, "origen": origen,
                                              "experimento_sha256": exp.sha256}, **piezas)
    print("{}: {} (lag máx {} s) -> {}".format(r.session_id, r.estado, r.lag_max_s, r.carpeta))
    if not args.sin_captura:
        _imprimir_captura(r.carpeta)
        if r.estado == sesion.COMPLETA:
            return 0 if _procesar_una(r.carpeta) else 1
    return 0 if r.estado == sesion.COMPLETA else 1


def _imprimir_captura(carpeta):
    import json
    import os
    try:
        with open(os.path.join(carpeta, "captura.json")) as f:
            c = json.load(f)
    except (OSError, ValueError) as e:
        print("captura: sin captura.json ({})".format(e))
        return False
    ps = c.get("port_stats", {})
    pc = c.get("pcap", {})
    print("captura: {} | port_stats {} ({} líneas, {} puertos) | pcap {} "
          "(descartes del kernel: {})".format(
              c.get("estado"), "ok" if ps.get("ok") else "MAL", ps.get("lineas"),
              len(ps.get("puertos", {})), "ok" if pc.get("ok") else "MAL",
              pc.get("descartados_kernel")))
    for iface, p in sorted(ps.get("puertos", {}).items()):
        if not p.get("ok"):
            print("   {}: {}".format(iface, p))
    for e in c.get("errores", []):
        print("   error: " + e)
    return c.get("estado") == "ok"


def _procesar_una(carpeta):
    """maestro.csv + validacion.json de una sesión. True si quedó `ok`."""
    from pgucc.casos import maestro, validar
    alm = composicion.almacen_sesion(carpeta)
    try:
        try:
            m = maestro.construir_maestro(alm)
            print("maestro: {filas} filas ({ventanas} ventanas x {puertos} puertos), "
                  "{con_ataque} con ataque, {con_victima} con víctima, "
                  "{transiciones} transiciones, {muestreo_malo} con muestreo malo".format(**m))
        except (OSError, ValueError) as e:
            print("maestro: no se pudo construir: {}".format(e))
        v = validar.validar_sesion(alm, composicion.lector_pcap())
    finally:
        alm.cerrar()
    print("validación: {}".format(v["estado"].upper()))
    for e in v["eventos"]:
        print("   {:4} {:4} {:18} {:6.1f} s  nominal {:>7} pps  real {:>8} pps  "
              "({}x)  cobertura {}{}{}".format(
                  e["evento_id"], e["host"], e["attack_type"], e["dur_s"], e["rate_pps"],
                  e["pps_real"], e["ratio_real_nominal"], e["cobertura"],
                  "  spoofed {}".format(e["frac_spoofed"]) if e["frac_spoofed"] is not None
                  and e["attack_type"] == "syn_flood_spoofed" else "",
                  "  <- " + ",".join(e["problemas"]) if e["problemas"] else ""))
    if v["residuo_por_host"]:
        print("   residuo fuera de etiqueta: {}".format(v["residuo_por_host"]))
    for m in v["motivos"]:
        print("   motivo: " + m)
    return v["estado"] == "ok"


def _procesar(args):
    malas = [c for c in args.carpetas if not _procesar_una(c)]
    return 1 if malas else 0


def _revisar_captura(args):
    return 0 if _imprimir_captura(args.carpeta) else 1


def parser():
    p = argparse.ArgumentParser(prog="pgucc")
    sub = p.add_subparsers(dest="comando", required=True)

    r = sub.add_parser("red", help="levantar la red Mininet")
    r.add_argument("--pingall", action="store_true", help="probar conectividad y salir")
    r.add_argument("--topologia", help="YAML de la red (por defecto $PGUCC_TOPOLOGIA)")
    r.add_argument("--controlador", help="host del controlador (por defecto $PGUCC_CONTROLADOR)")
    r.set_defaults(func=_red)

    pl = sub.add_parser("planear", help="mostrar los planes de los lotes (sin red)")
    pl.add_argument("--config", help="experimento (por defecto $PGUCC_EXPERIMENTO)")
    pl.add_argument("--topologia")
    pl.add_argument("--lote", help="solo este lote")
    pl.add_argument("--guardar", metavar="DIR", help="escribir cada plan como JSON en DIR/<lote>/")
    pl.set_defaults(func=_planear)

    se = sub.add_parser("sesion", help="correr una sesión de un lote")
    se.add_argument("--lote", required=True)
    se.add_argument("--idx", type=int, required=True)
    se.add_argument("--sin-captura", action="store_true", help="sin pcap ni port stats")
    se.add_argument("--recortar", type=int, metavar="S", help="solo los primeros S segundos (prueba)")
    se.add_argument("--config")
    se.add_argument("--topologia")
    se.set_defaults(func=_sesion)

    pr = sub.add_parser("procesar", help="maestro.csv + validación contra pcap de sesiones grabadas")
    pr.add_argument("carpetas", nargs="+")
    pr.set_defaults(func=_procesar)

    rc = sub.add_parser("revisar-captura", help="resumen de captura.json de una sesión")
    rc.add_argument("carpeta")
    rc.set_defaults(func=_revisar_captura)

    t = sub.add_parser("topologia", help="utilidades de topología")
    tsub = t.add_subparsers(dest="accion", required=True)
    g = tsub.add_parser("generar", help="escribir un YAML spine-leaf")
    g.add_argument("--spines", type=int, default=2)
    g.add_argument("--leaves", type=int, default=3)
    g.add_argument("--hosts-por-leaf", type=int, default=4)
    g.add_argument("--salida", required=True)
    g.set_defaults(func=_topologia_generar)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
