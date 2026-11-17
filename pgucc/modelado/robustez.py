"""
Robustez estadística (2.4): ¿la métrica es estable y la diferencia es real?

Trabaja sobre los puntajes fuera de pliegue del modo anidado (<vista>_oof.csv.gz).

1. Intervalo al 95 % de la PR-AUC de cada modelo con bootstrap por SESIONES
   (nucleo.estadistica.remuestreos): se re-muestrean las 28 sesiones con
   reemplazo y se recalcula la PR-AUC sobre sus filas.
2. Diferencia pareada ganador − otro, con los MISMOS re-muestreos: intervalo de
   la diferencia y proporción de re-muestreos en que gana el ganador. Si el
   intervalo cruza el 0, los dos modelos no se distinguen con estos datos.
3. Wilcoxon exacto por sesión (PR-AUC de cada sesión con ataques) del ganador
   contra la línea base y contra cada uno de los demás.
"""

import numpy as np
from sklearn.metrics import average_precision_score

from pgucc.nucleo import estadistica as E


def robustez(oof, siglas, ganador, n=2000, semilla=0, log=print):
    y = oof["label"].to_numpy()
    sesiones = sorted(oof["session_id"].unique())
    idx = {s: np.flatnonzero(oof["session_id"].to_numpy() == s) for s in sesiones}
    P = {m: oof[m].to_numpy() for m in siglas}

    aps = {m: [] for m in siglas}
    sin_pos = 0
    for r in E.remuestreos(sesiones, n, semilla):
        ii = np.concatenate([idx[s] for s in r])
        if not y[ii].any():
            sin_pos += 1
            continue
        for m in siglas:
            aps[m].append(float(average_precision_score(y[ii], P[m][ii])))

    con_pos = [s for s in sesiones if y[idx[s]].any()]
    por_sesion = {m: [float(average_precision_score(y[idx[s]], P[m][idx[s]])) for s in con_pos]
                  for m in siglas}

    modelos = {}
    for m in siglas:
        info = {"pr_auc": float(average_precision_score(y, P[m])),
                "ic95": E.intervalo(aps[m]),
                "pr_auc_por_sesion": dict(zip(con_pos, por_sesion[m]))}
        if m != ganador:
            d = [a - b for a, b in zip(aps[ganador], aps[m])]
            info["dif_ganador"] = dict(E.intervalo(d),
                                       prob_gana_ganador=sum(x > 0 for x in d) / len(d))
            info["wilcoxon_ganador"] = E.wilcoxon(por_sesion[ganador], por_sesion[m])
        modelos[m] = info
    return {"ganador": ganador, "n_bootstrap": len(aps[ganador]), "descartados_sin_positivos": sin_pos,
            "sesiones": len(sesiones), "sesiones_con_positivos": len(con_pos), "modelos": modelos}


def texto(res, orden):
    """Tabla legible: PR-AUC [IC95], diferencia con el ganador y Wilcoxon."""
    g = res["ganador"]
    lineas = ["   {:5} {:22} {:30} {}".format("", "PR-AUC [IC 95 %]", "ganador − modelo [IC 95 %]",
                                              "Wilcoxon por sesión (ganador vs modelo)")]
    for m in orden:
        i = res["modelos"][m]
        ic = "{:.3f} [{:.3f}–{:.3f}]".format(i["pr_auc"], i["ic95"]["bajo"], i["ic95"]["alto"])
        if m == g:
            lineas.append("   {:5} {:22} {}".format(m, ic, "(ganador)"))
            continue
        d = i["dif_ganador"]
        w = i["wilcoxon_ganador"]
        cruza = d["bajo"] <= 0 <= d["alto"]
        lineas.append("   {:5} {:22} {:+.3f} [{:+.3f} a {:+.3f}] {:4} gana {}/{}/{} (g/e/p) p={:.3f}".format(
            m, ic, d["mediana"], d["bajo"], d["alto"], "≈" if cruza else "", w["gana"], w["empata"],
            w["pierde"], w["p"]))
    return "\n".join(lineas)
