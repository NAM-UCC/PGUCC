"""
Gráficos de resultados de la Parte 2 (matplotlib). Solo LEEN lo que dejaron
`pgucc entrenar`, `autenticidad` y `robustez`: no entrenan nada.

Estilo: énfasis en lugar de arcoíris. El ganador de cada vista va en azul, la
línea base en naranja y el resto de los modelos en gris. Así se lee "quién
ganó y contra qué" sin tener que distinguir 9 colores. Rejilla y ejes tenues,
un solo eje por gráfico y etiquetas directas en lo importante.

Cada función devuelve una figura; `exportar_todo` las guarda como PNG.
"""

import json
import os
import sys

import matplotlib

if "ipykernel" not in sys.modules:      # fuera de Jupyter: sin pantalla, solo PNG
    matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import precision_recall_curve  # noqa: E402

from pgucc.nucleo import umbral as U  # noqa: E402

GANADOR = "#2a78d6"     # azul
BASE = "#eb6834"        # naranja
OTRO = "#b4b2ab"        # gris
TINTA = "#0b0b0b"
TINTA_2 = "#52514e"
REJILLA = "#e6e5e0"
FONDO = "#fcfcfb"
VISTAS = ["D1", "D2", "D3", "D4"]
TITULOS = {"D1": "D1 · floods TCP", "D2": "D2 · volumétricos", "D3": "D3 · spoofing",
           "D4": "D4 · baja tasa"}

plt.rcParams.update({
    "figure.facecolor": FONDO, "axes.facecolor": FONDO, "savefig.facecolor": FONDO,
    "axes.edgecolor": REJILLA, "axes.labelcolor": TINTA_2, "axes.titlecolor": TINTA,
    "axes.titlesize": 11, "axes.titleweight": "bold", "axes.labelsize": 9,
    "xtick.color": TINTA_2, "ytick.color": TINTA_2, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "axes.grid": True, "grid.color": REJILLA, "grid.linewidth": 0.8,
    "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
    "legend.fontsize": 8, "font.size": 9,
})


def _leer(ruta):
    with open(ruta) as f:
        return json.load(f)


class Resultados:
    """Acceso a los archivos de datos/modelos/<dataset>/."""

    def __init__(self, carpeta_modelos, carpeta_dataset=None, decisiones=None):
        self.c = carpeta_modelos
        self.d = carpeta_dataset
        self.decisiones = decisiones or {}

    def anidado(self, v):
        return _leer(os.path.join(self.c, "anidado", v + ".json"))

    def oof(self, v):
        return pd.read_csv(os.path.join(self.c, "anidado", v + "_oof.csv.gz"))

    def robustez(self, v):
        return _leer(os.path.join(self.c, "anidado", "robustez", v + ".json"))

    def autenticidad(self, v):
        return _leer(os.path.join(self.c, "autenticidad", v + ".json"))

    def errores(self, v):
        return _leer(os.path.join(self.c, "anidado", "errores", v + ".json"))

    def final(self, v):
        return _leer(os.path.join(self.c, "final", v + "_prueba.json"))

    def tiene_final(self):
        return all(os.path.exists(os.path.join(self.c, "final", v + "_prueba.json")) for v in VISTAS)

    def ganador(self, v):
        """El modelo elegido: el de la regla, salvo decisión declarada."""
        from pgucc.nucleo import protocolo
        return protocolo.elegido(v, self.anidado(v)["seleccion"]["ganador"], self.decisiones)


def _color(m, ganador):
    return GANADOR if m == ganador else BASE if m == "BASE" else OTRO


def _rejilla_2x2(alto=7.0):
    fig, ejes = plt.subplots(2, 2, figsize=(11, alto))
    return fig, dict(zip(VISTAS, ejes.ravel()))


def comparacion(res):
    """PR-AUC global (punto lleno) y del peor pliegue (punto hueco) por modelo,
    ordenados por peor pliegue: la regla que elige al ganador."""
    fig, ejes = _rejilla_2x2(7.5)
    for v, ax in ejes.items():
        doc = res.anidado(v)
        g = res.ganador(v)
        orden = sorted(doc["modelos"], key=lambda m: (doc["modelos"][m]["peor_pliegue"],
                                                       -doc["modelos"][m]["fp_victima"]))
        for i, m in enumerate(orden):
            r = doc["modelos"][m]
            c = _color(m, g)
            ax.plot([r["peor_pliegue"], r["pr_auc"]], [i, i], color=c, lw=2, solid_capstyle="round")
            ax.plot(r["pr_auc"], i, "o", color=c, ms=8, mec=FONDO, mew=2)
            ax.plot(r["peor_pliegue"], i, "o", color=FONDO, ms=8, mec=c, mew=2)
        ax.set_yticks(range(len(orden)))
        ax.set_yticklabels(orden)
        for t in ax.get_yticklabels():
            if t.get_text() == g:
                t.set_color(GANADOR)
                t.set_fontweight("bold")
        ax.set_xlim(0, 1.03)
        regla = doc["seleccion"]["ganador"]
        ax.set_title("{}  —  {}".format(TITULOS[v], "gana {}".format(g) if g == regla else
                                         "elegido {} (la regla daba {})".format(g, regla)), loc="left")
        ax.grid(axis="y", visible=False)
    ejes["D3"].set_xlabel("PR-AUC")
    ejes["D4"].set_xlabel("PR-AUC")
    fig.legend(handles=[
        plt.Line2D([], [], marker="o", ls="", color=TINTA_2, ms=7, mec=FONDO, label="global"),
        plt.Line2D([], [], marker="o", ls="", color=FONDO, ms=7, mec=TINTA_2, mew=2,
                   label="peor pliegue (ordena)"),
        plt.Line2D([], [], color=GANADOR, lw=3, label="elegido"),
        plt.Line2D([], [], color=BASE, lw=3, label="línea base"),
        plt.Line2D([], [], color=OTRO, lw=3, label="otros modelos")],
        loc="upper center", ncol=5, bbox_to_anchor=(0.5, 1.0))
    fig.suptitle("Comparación de modelos (validación anidada por sesión)", y=1.04,
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def curvas_pr(res, tope_fpr=0.01):
    """Curva precisión-recall del ganador y de la línea base, con el punto de
    operación (umbral con FPR <= tope) marcado."""
    fig, ejes = _rejilla_2x2()
    for v, ax in ejes.items():
        oof = res.oof(v)
        g = res.ganador(v)
        y = oof["label"].to_numpy()
        prev = y.mean()
        for m, c, z in (("BASE", BASE, 2), (g, GANADOR, 3)):
            p, r, _ = precision_recall_curve(y, oof[m].to_numpy())
            ax.plot(r, p, color=c, lw=2, zorder=z)
        p = oof[g].to_numpy()
        e = U.matriz(p, y, U.umbral_por_fpr(p, y, tope_fpr))
        ax.plot(e["recall"], e["precision"], "o", color=GANADOR, ms=9, mec=FONDO, mew=2, zorder=4)
        ax.annotate("operación: recall {:.2f}\nprecisión {:.2f}".format(e["recall"], e["precision"]),
                    (e["recall"], e["precision"]), xytext=(-12, -30), textcoords="offset points",
                    ha="right", fontsize=8, color=TINTA)
        ax.axhline(prev, color=TINTA_2, lw=1, ls=":")
        ax.set_xlim(0, 1.02)
        ax.set_ylim(0, 1.05)
        ax.set_title("{}  —  {} contra línea base".format(TITULOS[v], g), loc="left")
    for v in ("D3", "D4"):
        ejes[v].set_xlabel("recall (ventanas de ataque detectadas)")
    for v in ("D1", "D3"):
        ejes[v].set_ylabel("precisión (alarmas que eran ataque)")
    fig.legend(handles=[plt.Line2D([], [], color=GANADOR, lw=3, label="modelo elegido"),
                        plt.Line2D([], [], color=BASE, lw=3, label="línea base (una feature)"),
                        plt.Line2D([], [], marker="o", ls="", color=GANADOR, ms=8, mec=FONDO,
                                   label="punto de operación (≤ {:g} % de falsas alarmas)".format(
                                       100 * tope_fpr)),
                        plt.Line2D([], [], color=TINTA_2, lw=1, ls=":", label="azar")],
               loc="upper center", ncol=4, bbox_to_anchor=(0.5, 1.0))
    fig.suptitle("Curvas precisión-recall", y=1.04, fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def intervalos(res):
    """PR-AUC con intervalo al 95 % (bootstrap por sesión). Los modelos cuyo
    intervalo de diferencia con el ganador cruza el 0 van marcados con ≈."""
    fig, ejes = _rejilla_2x2(7.5)
    for v, ax in ejes.items():
        rb = res.robustez(v)
        g = res.ganador(v)
        orden = sorted(rb["modelos"], key=lambda m: rb["modelos"][m]["pr_auc"])
        for i, m in enumerate(orden):
            info = rb["modelos"][m]
            c = _color(m, g)
            ax.plot([info["ic95"]["bajo"], info["ic95"]["alto"]], [i, i], color=c, lw=2,
                    solid_capstyle="round")
            ax.plot(info["pr_auc"], i, "o", color=c, ms=7, mec=c, mew=0, zorder=3)
        etiquetas = []
        for m in orden:
            marca = " ≈" if m in rb.get("indistinguibles", []) else ""
            etiquetas.append(m + marca)
        ax.set_yticks(range(len(orden)))
        ax.set_yticklabels(etiquetas)
        for t in ax.get_yticklabels():
            if t.get_text() == g:
                t.set_color(GANADOR)
                t.set_fontweight("bold")
        ax.axvline(rb["modelos"][g]["pr_auc"], color=GANADOR, lw=1, ls=":")
        ax.set_xlim(0, 1.03)
        ax.set_title("{}  —  {} re-muestreos de sesiones".format(TITULOS[v], rb["n_bootstrap"]),
                     loc="left")
        ax.grid(axis="y", visible=False)
    for v in ("D3", "D4"):
        ejes[v].set_xlabel("PR-AUC (punto) e intervalo al 95 % (barra)")
    fig.suptitle("¿La diferencia es real?  ≈ = indistinguible del ganador de la regla (el intervalo de la diferencia cruza 0)",
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def antifuga(res):
    """Por vista: PR-AUC real de LR y RF contra la nube de 30 corridas con
    etiquetas desplazadas, el modelo con solo metadatos y la línea base."""
    fig, ejes = _rejilla_2x2()
    for v, ax in ejes.items():
        a = res.autenticidad(v)
        filas = []
        meta = max(r["pr_auc"] for r in a["metadatos"].values())
        filas.append(("solo metadatos (mejor)", [meta], OTRO))
        for d in a["desplazadas"]:
            filas.append(("{} con etiquetas desplazadas".format(d["modelo"]), d["pr_auc_desplazadas"], OTRO))
        filas.append(("línea base (features)", [a["pr_auc_base_features"]], BASE))
        for d in a["desplazadas"]:
            filas.append(("{} real".format(d["modelo"]), [d["pr_auc_real"]], GANADOR))
        rng = np.random.RandomState(0)
        for i, (nombre, vals, c) in enumerate(filas):
            jit = rng.uniform(-0.15, 0.15, len(vals)) if len(vals) > 1 else [0]
            ax.plot(vals, np.full(len(vals), i) + jit, "o", color=c, ms=6 if len(vals) > 1 else 9,
                    mec=FONDO, mew=1.5, alpha=0.9)
        ax.axvline(a["proporcion_positivos"], color=TINTA_2, lw=1, ls=":")
        ax.text(a["proporcion_positivos"] + 0.012, -0.45, "azar", fontsize=7, color=TINTA_2, va="center")
        ax.set_yticks(range(len(filas)))
        ax.set_yticklabels([f[0] for f in filas])
        ax.set_xlim(0, 1.03)
        p = max(d["p_valor"] for d in a["desplazadas"])
        ax.set_title("{}  —  {} · p = {:.3f}".format(
            TITULOS[v], "sin fuga" if not a["fuga_metadatos"] else "POSIBLE FUGA", p), loc="left")
        ax.grid(axis="y", visible=False)
    for v in ("D3", "D4"):
        ejes[v].set_xlabel("PR-AUC")
    fig.suptitle("Pruebas anti-fuga: sin el tráfico real, los modelos caen al azar",
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def victima(res):
    """Falsas alarmas sobre ventanas de la víctima en el umbral de operación."""
    fig, ejes = _rejilla_2x2()
    for v, ax in ejes.items():
        doc = res.anidado(v)
        g = res.ganador(v)
        orden = sorted(doc["modelos"], key=lambda m: doc["modelos"][m]["fp_victima"])
        vals = [doc["modelos"][m]["fp_victima"] for m in orden]
        ax.barh(range(len(orden)), vals, color=[_color(m, g) for m in orden], height=0.7,
                edgecolor=FONDO, linewidth=2)
        for i, x in enumerate(vals):
            ax.text(x + max(vals) * 0.01 + 1, i, str(x), va="center", fontsize=8, color=TINTA)
        ax.set_yticks(range(len(orden)))
        ax.set_yticklabels(orden)
        for t in ax.get_yticklabels():
            if t.get_text() == g:
                t.set_color(GANADOR)
                t.set_fontweight("bold")
        ax.set_xlim(0, max(max(vals), 10) * 1.15)
        ax.set_title(TITULOS[v], loc="left")
        ax.grid(axis="y", visible=False)
    for v in ("D3", "D4"):
        ejes[v].set_xlabel("falsas alarmas sobre la víctima (ventanas, umbral de operación)")
    fig.suptitle("Falsas alarmas sobre la víctima: en la Parte 3 serían bloquear a quien se defiende",
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def extrapolacion_d3(res, carpeta_dataset, lote="entrenamiento"):
    """D3: tasa de cada sesión de ataque y puntaje medio que le dan DT y LR
    cuando esa sesión no estuvo en su entrenamiento."""
    df = pd.read_csv(os.path.join(carpeta_dataset, "D3_spoofing.csv"))
    df = df[df["lote"] == lote].reset_index(drop=True)
    oof = res.oof("D3")
    pos = df["label"] == 1
    t = pd.DataFrame({"sesion": df.loc[pos, "session_id"].str.slice(0, 17),
                      "rx_pps": df.loc[pos, "rx_pps"], "DT": oof.loc[pos, "DT"],
                      "LR": oof.loc[pos, "LR"], "pliegue": oof.loc[pos, "pliegue"]})
    g = t.groupby("sesion").agg(rx_pps=("rx_pps", "median"), DT=("DT", "mean"), LR=("LR", "mean"),
                                pliegue=("pliegue", "first")).sort_values("rx_pps")
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 3.8))
    x = range(len(g))
    nombres = [s.replace("entrenamiento-", "ses. ") for s in g.index]
    peor = int(np.argmin(g["DT"].to_numpy()))
    a1.bar(x, g["rx_pps"], color=[BASE if i == peor else OTRO for i in x], width=0.7,
           edgecolor=FONDO, linewidth=2)
    a1.set_xticks(list(x))
    a1.set_xticklabels(nombres, rotation=45, ha="right")
    a1.set_ylabel("rx_pps mediano del atacante")
    a1.set_title("Tasa de ataque por sesión", loc="left")
    a1.grid(axis="x", visible=False)
    a1.set_ylim(0, g["rx_pps"].max() * 1.3)
    a1.annotate("la más lenta: fuera del\nrango que vio el árbol", (peor, g["rx_pps"].iloc[peor]),
                xytext=(peor + 0.2, g["rx_pps"].max() * 1.12), fontsize=8, color=TINTA,
                arrowprops=dict(arrowstyle="-", color=TINTA_2, lw=1))
    a2.plot(list(x), g["DT"], "o", color=OTRO, ms=11, mec=FONDO, mew=2, label="DT (árbol)")
    a2.plot(list(x), g["LR"], "o", color=GANADOR, ms=8, mec=FONDO, mew=2, label="LR (ganador)")
    a2.set_xticks(list(x))
    a2.set_xticklabels(nombres, rotation=45, ha="right")
    a2.set_ylim(-0.05, 1.08)
    a2.set_ylabel("puntaje medio fuera de pliegue")
    a2.set_title("Lo que le dan los modelos sin haberla visto", loc="left")
    a2.legend(loc="center right")
    fig.suptitle("D3: el árbol no extrapola a una tasa que no vio; la LR sí", fontweight="bold",
                 color=TINTA)
    fig.tight_layout()
    return fig


def eventos(res):
    """% de ataques (eventos) detectados por modelo, con los episodios de falsa
    alarma por hora de puerto escritos al lado."""
    fig, ejes = _rejilla_2x2(7.5)
    for v, ax in ejes.items():
        e = res.errores(v)
        g = res.ganador(v)
        filas = sorted(e["todos_los_modelos"], key=lambda r: (r["frac_detectados"] or 0, -r["episodios_fp_por_hora"]))
        for i, r in enumerate(filas):
            m = r["modelo"]
            x = 100 * (r["frac_detectados"] or 0)
            c = _color(m, g)
            ax.plot([0, x], [i, i], color=c, lw=2, solid_capstyle="round")
            ax.plot(x, i, "o", color=c, ms=8, mec=FONDO, mew=2)
            ax.text(103, i, "{:.1f}/h".format(r["episodios_fp_por_hora"]), va="center", fontsize=8,
                    color=TINTA_2)
        ax.set_yticks(range(len(filas)))
        ax.set_yticklabels([r["modelo"] for r in filas])
        for t in ax.get_yticklabels():
            if t.get_text() == g:
                t.set_color(GANADOR)
                t.set_fontweight("bold")
        ax.set_xlim(0, 118)
        ax.set_xticks([0, 25, 50, 75, 100])
        ax.text(103, len(filas) - 0.3, "FA/h", fontsize=7, color=TINTA_2)
        ax.set_title("{}  —  {} ataques".format(TITULOS[v], e["eventos"]["eventos"]), loc="left")
        ax.grid(axis="y", visible=False)
    for v in ("D3", "D4"):
        ejes[v].set_xlabel("% de ataques detectados (al menos una ventana en alarma)")
    fig.suptitle("Detección por ataque. A la derecha: episodios de falsa alarma por hora de puerto",
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def errores_ganador(res):
    """Del ganador de cada vista: recall por tipo de ataque y falsas alarmas por rol."""
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.2))
    filas_t, filas_r = [], []
    for v in VISTAS:
        e = res.errores(v)
        for t in e["por_tipo"]:
            filas_t.append(("{} · {}".format(v, t["tipo"]), 100 * t["frac_detectados"], 100 * t["recall_ventanas"]))
        for r in e["fp_por_rol"]:
            if r["fp"]:
                filas_r.append(("{} · {}".format(v, {"victim": "víctima", "attacker": "atacante en reposo",
                                                    "legit": "legítimo", "idle": "ocioso"}[r["role"]]),
                                r["fp"]))
    y = range(len(filas_t))[::-1]
    a1.barh(list(y), [f[1] for f in filas_t], color=GANADOR, height=0.4, label="ataques detectados",
            edgecolor=FONDO, linewidth=1)
    a1.barh([i - 0.4 for i in y], [f[2] for f in filas_t], color=OTRO, height=0.4,
            label="ventanas detectadas", edgecolor=FONDO, linewidth=1)
    a1.set_yticks([i - 0.2 for i in y])
    a1.set_yticklabels([f[0] for f in filas_t])
    a1.set_xlim(0, 105)
    a1.set_xlabel("%")
    a1.set_title("Elegidos: detección por tipo de ataque", loc="left")
    a1.legend(loc="upper center", bbox_to_anchor=(0.45, -0.14), ncol=2)
    a1.grid(axis="y", visible=False)
    y2 = range(len(filas_r))[::-1]
    a2.barh(list(y2), [f[1] for f in filas_r], color=GANADOR, height=0.6, edgecolor=FONDO, linewidth=2)
    for i, f in zip(y2, filas_r):
        a2.text(f[1] + 1, i, str(f[1]), va="center", fontsize=8, color=TINTA)
    a2.set_yticks(list(y2))
    a2.set_yticklabels([f[0] for f in filas_r])
    a2.set_xlabel("ventanas normales en alarma")
    a2.set_title("Elegidos: ¿sobre quién caen las falsas alarmas?", loc="left")
    a2.grid(axis="y", visible=False)
    fig.suptitle("Análisis de errores de los modelos elegidos (ninguna falsa alarma sobre tráfico legítimo ni flash crowd)",
                 fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def validacion_vs_prueba(res):
    """Lo que prometía la validación (hueco) contra lo que dio el lote de prueba
    (lleno), para PR-AUC, recall y precisión en el umbral. En la PR-AUC de
    prueba, la barra es el intervalo al 95 % y el punto naranja la línea base."""
    fig, ejes = plt.subplots(1, 3, figsize=(12, 3.6), sharey=True)
    vistas = VISTAS[::-1]
    for ax, (clave, titulo) in zip(ejes, (("pr_auc", "PR-AUC"), ("recall", "recall en el umbral"),
                                          ("precision", "precisión en el umbral"))):
        for i, v in enumerate(vistas):
            f = res.final(v)
            val = f["validacion"]
            if clave == "pr_auc":
                vv = res.anidado(v)["modelos"][f["modelo"]]["pr_auc"]
                pp = f["resultado"]["pr_auc"]
                ic = f["resultado"]["ic95"]
                ax.plot([ic["bajo"], ic["alto"]], [i, i], color=GANADOR, lw=2, solid_capstyle="round")
                ax.plot(f["linea_base"]["pr_auc"], i, "o", color=BASE, ms=7, mec=FONDO, mew=1.5)
            else:
                vv = val[clave]
                pp = f["resultado"]["en_umbral"][clave]
            ax.plot(vv, i, "o", color=FONDO, ms=9, mec=TINTA_2, mew=2, zorder=3)
            ax.plot(pp, i, "o", color=GANADOR, ms=8, mec=FONDO, mew=1.5, zorder=4)
            ax.text(1.03, i, "{:.2f}".format(pp), va="center", fontsize=8, color=TINTA)
        ax.set_xlim(0, 1.12)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.set_title(titulo, loc="left")
        ax.grid(axis="y", visible=False)
    ejes[0].set_yticks(range(len(vistas)))
    ejes[0].set_yticklabels(["{} · {}".format(v, res.final(v)["modelo"]) for v in vistas])
    fig.legend(handles=[
        plt.Line2D([], [], marker="o", ls="", color=FONDO, ms=8, mec=TINTA_2, mew=2, label="validación (entrenamiento)"),
        plt.Line2D([], [], marker="o", ls="", color=GANADOR, ms=8, mec=FONDO, label="lote de prueba"),
        plt.Line2D([], [], color=GANADOR, lw=2, label="IC 95 % en prueba"),
        plt.Line2D([], [], marker="o", ls="", color=BASE, ms=7, mec=FONDO, label="línea base en prueba")],
        loc="upper center", ncol=4, bbox_to_anchor=(0.5, 1.02))
    fig.suptitle("Evaluación final en el lote de prueba (10 sesiones que nunca se usaron para elegir)",
                 y=1.1, fontweight="bold", color=TINTA)
    fig.tight_layout()
    return fig


def defensa_tiempos(ev):
    """Cada ataque del lote: segundos hasta la primera detección (hueco) y hasta
    el bloqueo (lleno), por vista. Los ya bloqueados al empezar van en 0."""
    ataques = [a for s in ev["sesiones_detalle"] for a in s["evaluacion"]["ataques"]]
    vistas = [v for v in VISTAS if any(a["vista"] == v for a in ataques)][::-1]
    fig, ax = plt.subplots(figsize=(10, 3.6))
    rng = np.random.RandomState(0)
    for i, v in enumerate(vistas):
        xs = [a for a in ataques if a["vista"] == v]
        jit = rng.uniform(-0.18, 0.18, len(xs))
        td = [a["t_deteccion_s"] for a in xs]
        tb = [a["t_bloqueo_s"] for a in xs]
        ax.plot([t for t in td if t is not None], [i + j for t, j in zip(td, jit) if t is not None], "o",
                color=FONDO, mec=TINTA_2, mew=1.5, ms=7, zorder=3)
        ax.plot([t for t in tb if t is not None], [i + j for t, j in zip(tb, jit) if t is not None], "o",
                color=GANADOR, mec=FONDO, mew=1, ms=7, zorder=4)
        no = sum(1 for t in tb if t is None)
        x = ev["por_vista"][v]
        ax.text(1.01, i, "{}/{} bloqueados · mediana {} s".format(
            x["bloqueados"], x["ataques"], "{:.1f}".format(x["t_bloqueo_mediana_s"]) if x["t_bloqueo_mediana_s"] is not None else "-")
            + (" · {} sin bloquear".format(no) if no else ""),
            transform=ax.get_yaxis_transform(), va="center", fontsize=8, color=TINTA)
    ax.set_yticks(range(len(vistas)))
    ax.set_yticklabels([TITULOS[v] for v in vistas])
    ax.set_xlabel("segundos desde el inicio REAL del ataque")
    ax.grid(axis="y", visible=False)
    fig.legend(handles=[plt.Line2D([], [], marker="o", ls="", color=FONDO, mec=TINTA_2, mew=1.5, ms=7, label="primera alerta"),
                        plt.Line2D([], [], marker="o", ls="", color=GANADOR, mec=FONDO, ms=7, label="bloqueo instalado")],
               loc="upper center", ncol=2, bbox_to_anchor=(0.45, 1.02))
    fig.suptitle("Defensor en vivo, lote {}: ¿cuánto tarda en detectar y en bloquear?".format(ev["lote"]),
                 y=1.1, fontweight="bold", color=TINTA)
    fig.tight_layout(rect=(0, 0, 0.78, 1))
    return fig


def defensa_mitigacion(ev):
    """Por ataque: qué fracción de sus paquetes llegó a la víctima antes del
    bloqueo, cuánta después y cuánta se frenó."""
    filas = []
    for s in ev["sesiones_detalle"]:
        for m in s.get("mitigacion") or []:
            env = m["enviados_antes"] + m["enviados_despues"]
            if env:
                filas.append(("{} {}".format(m["host"], m["attack_type"]), m["llegados_antes"] / env,
                              m["llegados_despues"] / env, s["session_id"][:14]))
    if not filas:
        return None
    filas.sort(key=lambda f: f[1] + f[2])
    fig, ax = plt.subplots(figsize=(10, max(3.0, 0.22 * len(filas) + 1.2)))
    y = range(len(filas))
    antes = [100 * f[1] for f in filas]
    despues = [100 * f[2] for f in filas]
    ax.barh(list(y), antes, color=OTRO, height=0.7, edgecolor=FONDO, linewidth=1, label="llegó antes del bloqueo")
    ax.barh(list(y), despues, left=antes, color=BASE, height=0.7, edgecolor=FONDO, linewidth=1,
            label="llegó después del bloqueo")
    ax.set_yticks(list(y))
    ax.set_yticklabels([f[0] for f in filas], fontsize=7)
    ax.set_xlim(0, 100)
    ax.set_xlabel("% de los paquetes del ataque que llegaron a la víctima (el resto se frenó)")
    ax.grid(axis="y", visible=False)
    m = ev.get("mitigacion") or {}
    ax.set_title("Mitigación por ataque · en total llegó el {:.1%} · tras el bloqueo, el {:.3%}".format(
        m.get("frac_llega_total") or 0, m.get("frac_llega_tras_bloqueo") or 0), loc="left")
    ax.legend(loc="lower right")
    fig.tight_layout()
    return fig


def exportar_defensa(ev, destino):
    os.makedirs(destino, exist_ok=True)
    rutas = []
    for nombre, f in (("10_defensa_tiempos", defensa_tiempos), ("11_defensa_mitigacion", defensa_mitigacion)):
        fig = f(ev)
        if fig is None:
            continue
        ruta = os.path.join(destino, "{}_{}.png".format(nombre, ev["lote"]))
        fig.savefig(ruta, dpi=150, bbox_inches="tight")
        plt.close(fig)
        rutas.append(ruta)
    return rutas


def exportar_todo(res, carpeta_dataset, destino, tope_fpr=0.01):
    """Guarda todos los gráficos como PNG (150 ppp) en `destino`. Devuelve las rutas."""
    os.makedirs(destino, exist_ok=True)
    figuras = {
        "01_comparacion_modelos": lambda: comparacion(res),
        "02_curvas_pr": lambda: curvas_pr(res, tope_fpr),
        "03_intervalos_bootstrap": lambda: intervalos(res),
        "04_antifuga": lambda: antifuga(res),
        "05_falsas_alarmas_victima": lambda: victima(res),
        "06_extrapolacion_d3": lambda: extrapolacion_d3(res, carpeta_dataset),
    }
    if os.path.isdir(os.path.join(res.c, "anidado", "errores")):
        figuras["07_deteccion_por_ataque"] = lambda: eventos(res)
        figuras["08_errores_ganadores"] = lambda: errores_ganador(res)
    if res.tiene_final():
        figuras["09_validacion_vs_prueba"] = lambda: validacion_vs_prueba(res)
    rutas = []
    for nombre, f in figuras.items():
        fig = f()
        ruta = os.path.join(destino, nombre + ".png")
        fig.savefig(ruta, dpi=150, bbox_inches="tight")
        plt.close(fig)
        rutas.append(ruta)
    return rutas
