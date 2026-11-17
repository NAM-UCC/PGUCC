"""
Caso de uso: grabar un lote entero, sin intervención y reanudable.

- Un plan está HECHO si alguna de sus sesiones en disco tiene validación `ok`,
  origen `automatico` y el mismo experimento (sha256). Los hechos se saltan:
  si la corrida se corta (Ctrl+C, apagón), relanzarla sigue por lo que falta.
- Si una sesión sale mal (anómala, rechazada…), se reintenta hasta
  `reintentos` veces. La sesión mala queda en disco (y la fusión la rechaza)
  para poder estudiar por qué falló.
- Antes de cada sesión se mira el disco libre: sin espacio, se para.
- lote.json se reescribe después de cada sesión, a partir de lo que hay en
  disco (es un reflejo, no una fuente de verdad).

`correr(plan)` lo arma la CLI: graba la sesión, construye el maestro, valida
y devuelve el resultado; aquí no se sabe nada de Mininet.
"""

import time
from typing import Callable, List

from pgucc.nucleo.huella import huella

MIN_LIBRE_GB = 2.0


def hecho(infos_plan: List[dict], experimento_sha256: str, origen: str = "automatico") -> bool:
    """`origen` = "defensa" en los lotes con el defensor activo (Parte 3)."""
    return any(i.get("validacion") == "ok" and i.get("origen") == origen
               and i.get("experimento_sha256") == experimento_sha256 for i in infos_plan)


def generar_lote(planes, lote, experimento_sha256, repo, correr: Callable,
                 reintentos: int = 1, log: Callable[[str], None] = print,
                 min_libre_gb: float = MIN_LIBRE_GB) -> dict:
    origen = "defensa" if getattr(lote, "defensa", None) else "automatico"
    """`planes`: los del lote (ya recortados a un límite si se pidió).
    `lote`: experimento.Lote. Devuelve el contenido de lote.json."""
    try:
        for n, p in enumerate(planes, 1):
            previas = [i for i in repo.infos(lote.nombre) if i.get("plan_id") == p.plan_id]
            if hecho(previas, experimento_sha256, origen):
                log("[{}/{}] {} ya está hecho, se salta".format(n, len(planes), p.plan_id))
                continue
            for intento in range(1, reintentos + 2):
                libre = repo.libre_gb()
                if libre < min_libre_gb:
                    raise RuntimeError("quedan {:.1f} GB libres (mínimo {}): se para el lote"
                                       .format(libre, min_libre_gb))
                log("[{}/{}] {} intento {} ...".format(n, len(planes), p.plan_id, intento))
                r = correr(p)
                _escribir(repo, planes, lote, experimento_sha256)
                if r.get("validacion") == "ok":
                    break
                log("[{}/{}] {} salió {} / validación {}".format(
                    n, len(planes), p.plan_id, r.get("estado"), r.get("validacion")))
    finally:
        estado = _escribir(repo, planes, lote, experimento_sha256)
    return estado


def _escribir(repo, planes, lote, experimento_sha256):
    infos = repo.infos(lote.nombre)
    sesiones = []
    for p in planes:
        mias = sorted((i for i in infos if i.get("plan_id") == p.plan_id),
                      key=lambda i: i.get("inicio_ts", 0))
        sesiones.append({
            "plan_id": p.plan_id, "huella": huella(p),
            "hecho": hecho(mias, experimento_sha256,
                           "defensa" if getattr(lote, "defensa", None) else "automatico"),
            "intentos": [{"session_id": i["session_id"], "estado": i.get("estado"),
                          "validacion": i.get("validacion"), "lag_max_s": i.get("lag_max_s")}
                         for i in mias],
        })
    d = {"lote": lote.nombre, "rol": lote.rol, "semilla": lote.semilla,
         "experimento_sha256": experimento_sha256, "n_planes": len(planes),
         "hechos": sum(s["hecho"] for s in sesiones),
         "actualizado": time.strftime("%Y-%m-%d %H:%M:%S"), "sesiones": sesiones}
    alm = repo.almacen_lote(lote.nombre)
    try:
        alm.escribir_json("lote.json", d)
    finally:
        alm.cerrar()
    return d
