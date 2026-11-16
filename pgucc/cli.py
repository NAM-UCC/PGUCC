"""
Línea de comandos: `pgucc <comando>` (dentro del contenedor mininet).

    pgucc red --pingall          verifica la red y sale (código 0 si 0 % pérdida)
    pgucc red                    abre la CLI de Mininet
    pgucc planear [--lote X]     planes de los lotes, sin red (cobertura, ataques)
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
