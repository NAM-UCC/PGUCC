"""
Caso de uso: fusionar los lotes en un dataset (datos/datasets/<nombre>/):

  maestro.csv            todas las filas útiles, con columna `lote`
  D1_tcp_flood.csv …     una por vista (positivo/negativo; otras familias fuera)
  resumen.json           sesiones aceptadas/rechazadas y conteos por vista y lote

Las reglas (admisión, vistas, conteos) están en nucleo/fusion.py.
"""

import time

from pgucc.nucleo import features, vistas
from pgucc.nucleo import fusion as F


def fusionar(repo, nombre, lotes, experimento_sha256, roles_lote, forzar=False,
             excluir_transiciones=True) -> dict:
    if repo.existe_dataset(nombre) and not forzar:
        raise F.ErrorFusion("ya existe el dataset {} (otro nombre o --forzar)".format(nombre))
    infos = [i for lote in lotes for i in repo.infos(lote)]
    aceptadas, rechazadas = F.admitir(infos, experimento_sha256)
    if not aceptadas:
        raise F.ErrorFusion("ninguna sesión válida en {}".format(lotes))

    conteo = F.Conteo()
    maestro, por_vista = [], {v: [] for v in vistas.NOMBRES}
    descartadas = {"huecos": 0, "transicion": 0}
    fuentes = []
    for info in aceptadas:
        m, pv, d = F.repartir(repo.filas_maestro(info["carpeta"]), info["lote"],
                              info["session_id"], info["inicio_ts"], conteo,
                              excluir_transiciones)
        maestro += m
        for v in pv:
            por_vista[v] += pv[v]
        for k in d:
            descartadas[k] += d[k]
        fuentes.append({"session_id": info["session_id"], "lote": info["lote"],
                        "plan_id": info["plan_id"], "huella": info["huella"],
                        "filas": len(m), "lag_max_s": info.get("lag_max_s")})

    resumen = {
        "nombre": nombre, "creado": time.strftime("%Y-%m-%d %H:%M:%S"),
        "experimento_sha256": experimento_sha256, "lotes": list(lotes),
        "opciones": {"excluir_transiciones": excluir_transiciones, "descartar_huecos": True},
        "features": list(features.FEATURES),
        "sesiones_aceptadas": fuentes,
        "sesiones_rechazadas": rechazadas,
        "aceptadas_por_lote": {l: sum(1 for s in fuentes if s["lote"] == l) for l in lotes},
        "filas_descartadas": descartadas,
        "conteos": conteo.resumen(roles_lote),
        "archivos": dict({"maestro": "maestro.csv"},
                         **{v: vistas.archivo(v) for v in vistas.NOMBRES}),
    }
    alm = repo.almacen_dataset(nombre, vaciar=forzar)
    try:
        alm.escribir_csv("maestro.csv", F.COLUMNAS_MAESTRO, maestro)
        for v in vistas.NOMBRES:
            alm.escribir_csv(vistas.archivo(v), F.COLUMNAS_VISTA, por_vista[v])
        alm.escribir_json("resumen.json", resumen)
    finally:
        alm.cerrar()
    return resumen
