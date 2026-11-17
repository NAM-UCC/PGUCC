"""
Métricas del defensor (Parte 3), puras. Comparan lo que decidió el defensor
(eventos del motor) con lo que pasó de verdad (etiquetas.jsonl del generador).

- Intervalo de ataque: desde que un host pasa a label_ataque = 1 hasta su
  siguiente cambio de estado (tiempos REALES, sin ventanas de por medio).
- Por intervalo: detectado (alguna alerta de SU vista), bloqueado (algún
  bloqueo sobre ese host), y los tiempos de detección y de bloqueo desde el
  inicio real. Se aceptan eventos hasta `gracia_s` después del fin, porque la
  ventana que contiene el final se cierra después.
- Falso bloqueo: un bloqueo sobre un host que en ese momento no atacaba (fuera
  de todos sus intervalos ± gracia). Se clasifica por el rol del host en la
  sesión: legítimo, ocioso, víctima (servidor) o atacante en reposo.
"""

from collections import defaultdict
from typing import Dict, List

from pgucc.nucleo import catalogo

GRACIA_S = 4.0

# Protocolo que usa cada ataque: un bloqueo lo cubre si corta ese protocolo o todo IP.
PROTOCOLO = {"syn_flood": "tcp", "ack_flood": "tcp", "synack_flood": "tcp", "syn_flood_spoofed": "tcp",
             "syn_low_rate": "tcp", "udp_flood": "udp", "icmp_flood": "icmp"}


def intervalos(etiquetas: List[dict], fin_ts: float) -> List[dict]:
    por_host = defaultdict(list)
    for e in sorted(etiquetas, key=lambda e: e["ts"]):
        por_host[e["host"]].append(e)
    out = []
    for host, estados in sorted(por_host.items()):
        for i, e in enumerate(estados):
            if int(e.get("label_ataque") or 0) != 1:
                continue
            fin = estados[i + 1]["ts"] if i + 1 < len(estados) else fin_ts
            tipo = e["attack_type"]
            out.append({"host": host, "inicio": float(e["ts"]), "fin": float(fin), "attack_type": tipo,
                        "vista": catalogo.ATAQUES[tipo]["vista"], "evento_id": e.get("evento_id")})
    return out


def _atacando(ints, host, ts, gracia):
    return any(i["host"] == host and i["inicio"] - gracia <= ts <= i["fin"] + gracia for i in ints)


def evaluar(eventos: List[dict], etiquetas: List[dict], roles: Dict[str, str], fin_ts: float,
            gracia_s: float = GRACIA_S) -> dict:
    ints = intervalos(etiquetas, fin_ts)
    ataques = []
    for it in ints:
        dentro = [e for e in eventos if e["host"] == it["host"]
                  and it["inicio"] <= e["ts"] <= it["fin"] + gracia_s]
        alertas = [e["ts"] for e in dentro if e["evento"] == "alerta" and e["vista"] == it["vista"]]
        bloqueos = [e for e in dentro if e["evento"] == "bloqueo"]
        # ¿Ya estaba bloqueado al empezar? (un bloqueo anterior del mismo host,
        # todavía vigente, que corta el protocolo de este ataque: p. ej. una
        # reincidencia). Entonces su tráfico se descarta desde el primer paquete.
        proto = PROTOCOLO[it["attack_type"]]
        previo = [e for e in eventos if e["evento"] == "bloqueo" and e["host"] == it["host"]
                  and e["ts"] < it["inicio"] <= e.get("hasta", e["ts"] + e.get("duracion_s", 0))
                  and ("ip" in e["protocolos"] or proto in e["protocolos"])]
        bloqueado = bool(bloqueos) or bool(previo)
        t_b = 0.0 if previo else ((min(e["ts"] for e in bloqueos) - it["inicio"]) if bloqueos else None)
        ataques.append(dict(it, dur_s=it["fin"] - it["inicio"],
                            detectado=bool(alertas),
                            t_deteccion_s=(min(alertas) - it["inicio"]) if alertas else None,
                            bloqueado=bloqueado, ya_bloqueado=bool(previo), t_bloqueo_s=t_b,
                            vista_bloqueo=(previo or bloqueos)[0]["vista"] if bloqueado else None))
    falsos = []
    for e in eventos:
        if e["evento"] == "bloqueo" and not _atacando(ints, e["host"], e["ts"], gracia_s):
            falsos.append({"ts": e["ts"], "host": e["host"], "vista": e["vista"],
                           "duracion_s": e["duracion_s"],
                           "rol": "atacante en reposo" if roles.get(e["host"]) == "attacker" else
                           {"victim": "víctima", "legit": "legítimo", "idle": "ocioso"}.get(
                               roles.get(e["host"]), roles.get(e["host"]))})
    protegidos = [e for e in eventos if e["evento"] == "protegido"]
    return {"ataques": ataques, "falsos_bloqueos": falsos,
            "protegidos": [{"ts": e["ts"], "host": e["host"], "vista": e["vista"],
                            "durante_ataque": any(i["host"] != e["host"] and i["inicio"] <= e["ts"] <= i["fin"]
                                                  for i in ints)} for e in protegidos]}


def resumen(evaluaciones: List[dict]) -> dict:
    """Agrega varias sesiones: por vista, ataques detectados/bloqueados y
    tiempos; falsos bloqueos por rol."""
    from pgucc.nucleo.estadistica import percentil
    por_vista = defaultdict(list)
    for ev in evaluaciones:
        for a in ev["ataques"]:
            por_vista[a["vista"]].append(a)
    out = {"por_vista": {}, "falsos_bloqueos": defaultdict(int), "protegidos": 0}
    for v, xs in sorted(por_vista.items()):
        td = [a["t_deteccion_s"] for a in xs if a["detectado"]]
        tb = [a["t_bloqueo_s"] for a in xs if a["bloqueado"]]
        out["por_vista"][v] = {
            "ataques": len(xs), "detectados": len(td), "bloqueados": len(tb),
            "t_deteccion_mediana_s": percentil(td, 50) if td else None,
            "t_deteccion_max_s": max(td) if td else None,
            "t_bloqueo_mediana_s": percentil(tb, 50) if tb else None,
            "t_bloqueo_max_s": max(tb) if tb else None}
    for ev in evaluaciones:
        for f in ev["falsos_bloqueos"]:
            out["falsos_bloqueos"][f["rol"]] += 1
        out["protegidos"] += len(ev["protegidos"])
    out["falsos_bloqueos"] = dict(out["falsos_bloqueos"])
    return out


def mitigacion(inicio: float, fin: float, t_bloqueo, enviados, llegados, attack_type: str,
               ip_victima: str) -> dict:
    """Paquetes del ataque (firma de nucleo.validacion) que el atacante ENVÍA y
    que LLEGAN a la víctima, antes y después del bloqueo. `enviados` = pcap del
    puerto del atacante; `llegados` = pcap del puerto de la víctima, filtrado por
    la MAC del atacante. Sin bloqueo, todo cuenta como "antes"."""
    from pgucc.nucleo import validacion as V

    def contar(paquetes, desde, hasta):
        return sum(1 for p in paquetes if desde <= p.ts < hasta and V.coincide(p, attack_type, ip_victima))
    corte = fin if t_bloqueo is None else min(max(t_bloqueo, inicio), fin)
    env_antes, env_despues = contar(enviados, inicio, corte), contar(enviados, corte, fin)
    lle_antes, lle_despues = contar(llegados, inicio, corte), contar(llegados, corte, fin)
    return {"segundos_antes": corte - inicio, "segundos_despues": fin - corte,
            "enviados_antes": env_antes, "llegados_antes": lle_antes,
            "enviados_despues": env_despues, "llegados_despues": lle_despues,
            "frac_llega_despues": (lle_despues / env_despues) if env_despues else None,
            "frac_total_frenado": (1 - (lle_antes + lle_despues) / (env_antes + env_despues))
            if env_antes + env_despues else None}
