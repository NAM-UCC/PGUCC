"""
Evaluación final en el lote de PRUEBA (2.6). Se hace UNA vez por vista, con el
modelo y el umbral ya fijados en finalizar(); nada de lo que salga aquí puede
volver a usarse para elegir.

Para cada vista: el modelo elegido contra la línea base (también entrenada con
todo el lote de entrenamiento y con su propio umbral):
- PR-AUC con intervalo al 95 % por bootstrap de las sesiones de prueba;
- métricas en el umbral de operación (recall, precisión, FPR, FP sobre la víctima);
- eventos: ataques detectados, latencia, episodios de falsa alarma por hora;
- detección por tipo de ataque;
- diferencia con la línea base (bootstrap pareado);
- comparación con lo que prometía la validación.
"""

import numpy as np
from sklearn.metrics import average_precision_score

from pgucc.modelado import datos
from pgucc.nucleo import estadistica as E
from pgucc.nucleo import eventos as EV
from pgucc.nucleo import umbral as U


def _filas(df, alarma):
    return [{"session_id": s, "host": h, "t_rel": t, "label": int(l), "alarma": bool(a),
             "attack_type": at, "rx_pps": float(r)}
            for s, h, t, l, a, at, r in zip(df["session_id"], df["host"], df["t_rel"], df["label"],
                                            alarma, df["attack_type"].fillna(""), df["rx_pps"])]


def medir(df, puntajes, umbral):
    y = df["label"].to_numpy()
    alarma = puntajes >= umbral
    vic = ((y == 0) & (df["label_victim"].to_numpy() == 1))
    filas = _filas(df, alarma)
    evs = EV.eventos(filas)
    por_tipo = {}
    for tipo in sorted(set(e["attack_type"] for e in evs)):
        por_tipo[tipo] = EV.resumen([e for e in evs if e["attack_type"] == tipo])
    return {"pr_auc": float(average_precision_score(y, puntajes)),
            "en_umbral": U.matriz(puntajes, y, umbral),
            "fp_victima": int(alarma[vic].sum()),
            "eventos": EV.resumen(evs), "falsas_alarmas": EV.falsas_alarmas(filas),
            "por_tipo": por_tipo,
            "no_detectados": [e for e in evs if not e["detectado"]]}


def evaluar_final(df, modelo, meta, base, meta_base, n_boot=2000, semilla=0):
    from pgucc.modelado import artefactos
    _, y, _ = datos.X_y_grupos(df)
    p = artefactos.puntuar(modelo, meta, artefactos.entrada(df, meta))
    pb = artefactos.puntuar(base, meta_base, artefactos.entrada(df, meta_base))
    r = medir(df, p, meta["umbral"])
    rb = medir(df, pb, meta_base["umbral"])

    sesiones = sorted(df["session_id"].unique())
    idx = {s: np.flatnonzero(df["session_id"].to_numpy() == s) for s in sesiones}
    ap_m, ap_b = [], []
    for rem in E.remuestreos(sesiones, n_boot, semilla):
        ii = np.concatenate([idx[s] for s in rem])
        if not y[ii].any():
            continue
        ap_m.append(float(average_precision_score(y[ii], p[ii])))
        ap_b.append(float(average_precision_score(y[ii], pb[ii])))
    r["ic95"] = E.intervalo(ap_m)
    rb["ic95"] = E.intervalo(ap_b)
    dif = [a - b for a, b in zip(ap_m, ap_b)]

    val = meta["validacion_con_params_finales"]
    return {
        "vista": meta["vista"], "modelo": meta["modelo"], "params": meta["params_texto"],
        "umbral": meta["umbral"], "lote": None, "filas": int(len(y)), "positivos": int(y.sum()),
        "sesiones": len(sesiones), "sesiones_con_ataque": int(sum(1 for s in sesiones if y[idx[s]].any())),
        "n_bootstrap": len(ap_m),
        "resultado": r, "linea_base": dict(rb, modelo="BASE", detalle=meta_base.get("detalle")),
        "dif_con_base": dict(E.intervalo(dif), prob_gana_modelo=sum(d > 0 for d in dif) / len(dif)),
        "validacion": {"recall": val["recall"], "precision": val["precision"], "fpr": val["fpr"]},
        "tipo": meta.get("tipo", "sklearn"),
    }
