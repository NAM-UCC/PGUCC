"""
Línea de comandos: `pgucc <comando>` (dentro del contenedor mininet).

    pgucc red --pingall          verifica la red y sale (código 0 si 0 % pérdida)
    pgucc red                    abre la CLI de Mininet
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


def parser():
    p = argparse.ArgumentParser(prog="pgucc")
    sub = p.add_subparsers(dest="comando", required=True)

    r = sub.add_parser("red", help="levantar la red Mininet")
    r.add_argument("--pingall", action="store_true", help="probar conectividad y salir")
    r.add_argument("--topologia", help="YAML de la red (por defecto $PGUCC_TOPOLOGIA)")
    r.add_argument("--controlador", help="host del controlador (por defecto $PGUCC_CONTROLADOR)")
    r.set_defaults(func=_red)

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
