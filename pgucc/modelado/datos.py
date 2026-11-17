"""
Carga de las vistas D1–D4 de un dataset fusionado (datos/datasets/<nombre>/).

Una vista es un CSV con las columnas de nucleo.fusion.COLUMNAS_VISTA. Aquí se
lee con tipos explícitos, se filtra por lote y se separa en:
- X: las 7 features de nucleo.features (lo ÚNICO que ve el modelo);
- y: la columna `label` (0/1);
- grupos: `session_id` (para que una sesión nunca quede a ambos lados).
"""

import os

import pandas as pd

from pgucc.nucleo import features, fusion, vistas

TIPOS = {
    "lote": str, "session_id": str, "host": str, "dpid": "int64", "port": "int64",
    "win_inicio": float, "win_fin": float, "t_rel": float, "label": "int64",
    "label_ataque": "int64", "label_victim": "int64", "role": str,
    "attack_type": str, "traffic_type": str, "transition": "int64",
}
TIPOS.update({f: float for f in features.FEATURES})


class ErrorDatos(ValueError):
    pass


def ruta_vista(carpeta_dataset, vista):
    if vista not in vistas.NOMBRES:
        raise ErrorDatos("vista desconocida {!r}; son {}".format(vista, sorted(vistas.NOMBRES)))
    return os.path.join(carpeta_dataset, vistas.archivo(vista))


def cargar_vista(carpeta_dataset, vista, lote=None):
    """DataFrame de la vista; si se da `lote`, solo sus filas. Verifica columnas,
    etiquetas 0/1 y que no haya features vacías."""
    ruta = ruta_vista(carpeta_dataset, vista)
    if not os.path.exists(ruta):
        raise ErrorDatos("no existe {} (¿se fusionó el dataset?)".format(ruta))
    df = pd.read_csv(ruta, dtype=TIPOS, keep_default_na=False, na_values={f: [""] for f in
                                                                           features.FEATURES})
    faltan = [c for c in fusion.COLUMNAS_VISTA if c not in df.columns]
    if faltan:
        raise ErrorDatos("{}: faltan columnas {}".format(ruta, faltan))
    if lote is not None:
        if lote not in set(df["lote"]):
            raise ErrorDatos("{}: no hay filas del lote {!r} (hay {})".format(
                ruta, lote, sorted(set(df["lote"]))))
        df = df[df["lote"] == lote].reset_index(drop=True)
    if not df["label"].isin([0, 1]).all():
        raise ErrorDatos("{}: label con valores distintos de 0/1".format(ruta))
    if df[features.FEATURES].isna().any().any():
        raise ErrorDatos("{}: hay features vacías".format(ruta))
    return df


def X_y_grupos(df, columnas=None):
    """(X, y, grupos) listos para sklearn. X tiene las features en el orden de
    nucleo.features.FEATURES, o las `columnas` dadas (pruebas de fuga y
    experimentos con subconjuntos de features)."""
    return (df[list(columnas or features.FEATURES)].to_numpy(dtype=float),
            df["label"].to_numpy(dtype=int),
            df["session_id"].to_numpy())


def conteos_por_sesion(df):
    """{session_id: (filas, positivos)}: la entrada de nucleo.pliegues."""
    g = df.groupby("session_id")["label"].agg(["size", "sum"])
    return {sid: (int(r["size"]), int(r["sum"])) for sid, r in g.iterrows()}


def resumen_vista(df):
    """Una fila por sesión: filas, positivos, tipos de ataque positivos y
    ventanas de la víctima (para la exploración del notebook)."""
    pos = df[df["label"] == 1]
    out = pd.DataFrame({
        "filas": df.groupby("session_id").size(),
        "positivos": df.groupby("session_id")["label"].sum(),
        "victima": df.groupby("session_id")["label_victim"].sum(),
    })
    tipos = pos.groupby("session_id")["attack_type"].agg(lambda s: ",".join(sorted(set(s))))
    out["tipos"] = tipos.reindex(out.index).fillna("")
    return out.sort_values("positivos", ascending=False)
