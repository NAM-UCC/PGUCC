"""
Análisis de errores y métricas por evento (2.5).

Sobre los puntajes fuera de pliegue del modo anidado y con el umbral de
operación de cada modelo (FPR <= tope), responde:

- ¿Qué ataques se escapan? Recall por ventana y % de EVENTOS detectados por
  tipo de ataque y por tasa del atacante (rx_pps).
- ¿Cuánto tarda en detectar? Latencia por evento (nucleo.eventos).
- ¿Sobre qué tráfico normal dispara? Falsas alarmas por rol (víctima,
  legítimo, ocioso) y por tipo de tráfico (http, iperf, ping, flash crowd).
- ¿Cuántas falsas alarmas por hora? Ventanas y episodios por hora de puerto.
"""

import numpy as np
import pandas as pd

from pgucc.nucleo import eventos as EV

TRAMOS_PPS = [0, 50, 500, 1000, 2000, np.inf]


def unir(oof, df):
    """Agrega a los puntajes fuera de pliegue las columnas de la vista que
    hacen falta (traffic_type, rx_pps). Verifica que las filas coincidan."""
    if len(oof) != len(df) or not (oof["session_id"].to_numpy() == df["session_id"].to_numpy()).all() \
            or not np.allclose(oof["t_rel"].to_numpy(), df["t_rel"].to_numpy()):
        raise ValueError("los puntajes fuera de pliegue no coinciden fila a fila con la vista")
    out = oof.copy()
    out["traffic_type"] = df["traffic_type"].fillna("").to_numpy()
    out["rx_pps"] = df["rx_pps"].to_numpy()
    return out


def _filas(t, alarma):
    return [{"session_id": s, "host": h, "t_rel": tr, "label": int(l), "alarma": bool(a),
             "attack_type": at, "rx_pps": float(r)}
            for s, h, tr, l, a, at, r in zip(t["session_id"], t["host"], t["t_rel"], t["label"],
                                            alarma, t["attack_type"].fillna(""), t["rx_pps"])]


def analizar(t, modelo, umbral):
    """Desglose completo de un modelo. `t` = unir(oof, df)."""
    alarma = t[modelo].to_numpy() >= umbral
    filas = _filas(t, alarma)
    evs = EV.eventos(filas)
    ev = pd.DataFrame(evs)
    pos = t["label"] == 1
    neg = ~pos

    por_tipo = []
    for tipo, g in t[pos].groupby("attack_type"):
        e = [x for x in evs if x["attack_type"] == tipo]
        r = EV.resumen(e)
        por_tipo.append(dict(tipo=tipo, ventanas=int(len(g)), recall_ventanas=float(alarma[g.index].mean()),
                             **r))

    ev["tramo"] = pd.cut(ev["rx_pps_mediano"], TRAMOS_PPS, right=False).astype(str)
    por_tasa = []
    for tramo, g in ev.groupby("tramo", sort=False):
        por_tasa.append(dict(tramo_pps=tramo, **EV.resumen(g.to_dict("records"))))
    por_tasa.sort(key=lambda r: float(r["tramo_pps"].strip("[").split(",")[0]))

    def fp_por(col):
        out = []
        for k, g in t[neg].groupby(col):
            fp = int(alarma[g.index].sum())
            out.append({col: k or "(sin tráfico)", "ventanas": int(len(g)), "fp": fp,
                        "fpr": fp / len(g)})
        return sorted(out, key=lambda r: -r["fp"])

    return {
        "modelo": modelo, "umbral": float(umbral),
        "eventos": EV.resumen(evs),
        "falsas_alarmas": EV.falsas_alarmas(filas),
        "por_tipo": por_tipo, "por_tasa": por_tasa,
        "fp_por_rol": fp_por("role"), "fp_por_trafico": fp_por("traffic_type"),
        "no_detectados": [e for e in evs if not e["detectado"]],
        "lista_eventos": evs,
    }


def resumen_modelos(t, umbrales):
    """Por modelo: eventos detectados, latencias y episodios de falsa alarma por hora."""
    filas = []
    for m, u in umbrales.items():
        alarma = t[m].to_numpy() >= u
        f = _filas(t, alarma)
        r = EV.resumen(EV.eventos(f))
        fa = EV.falsas_alarmas(f)
        filas.append(dict(modelo=m, **r, episodios_fp_por_hora=fa["episodios_fp_por_hora"]))
    return pd.DataFrame(filas).set_index("modelo")
