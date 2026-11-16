"""
Huella de un plan: sha256 de su CONTENIDO (roles, calendario, comandos, tasas),
sin identificadores (plan_id, lote, idx, semilla). Dos sesiones con la misma
huella son la misma "película" aunque tengan otro nombre, por ejemplo si se
relanza una semilla. La fusión rechaza duplicados y exige que el lote de prueba
no comparta huellas con el de entrenamiento.
"""

import hashlib
import json
from typing import Dict, Iterable, List

from pgucc.nucleo.plan import Plan

_IDENTIFICADORES = ("plan_id", "lote", "idx", "semilla_sesion")


def huella(plan: Plan) -> str:
    d = plan.a_dict()
    for k in _IDENTIFICADORES:
        d.pop(k, None)
    canonico = json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonico.encode()).hexdigest()


def duplicadas(huellas: Iterable[str]) -> List[str]:
    vistas, dup = set(), []
    for h in huellas:
        if h in vistas and h not in dup:
            dup.append(h)
        vistas.add(h)
    return dup


def compartidas(por_lote: Dict[str, Iterable[str]]) -> List[str]:
    """Huellas que aparecen en más de un lote (debe ser vacío)."""
    dueno, cruzadas = {}, set()
    for lote, hs in por_lote.items():
        for h in hs:
            if h in dueno and dueno[h] != lote:
                cruzadas.add(h)
            dueno.setdefault(h, lote)
    return sorted(cruzadas)
