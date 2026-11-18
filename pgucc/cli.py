"""
Línea de comandos: `pgucc <comando>` (dentro del contenedor mininet).

    pgucc red --pingall          verifica la red y sale (código 0 si 0 % pérdida)
    pgucc red                    abre la CLI de Mininet
    pgucc planear [--lote X]     planes de los lotes, sin red (cobertura, ataques)
    pgucc sesion --lote L --idx N [--sin-captura] [--recortar S]
    pgucc revisar-captura <carpeta>   muestreo de port stats y pcap de una sesión
    pgucc procesar <carpeta>...       maestro.csv + validacion.json (se hace solo al final de cada sesión)
    pgucc generar [--limite L=N] [--fusionar NOMBRE]   graba los lotes (reanudable)
    pgucc fusionar --nombre NOMBRE    dataset maestro + D1–D4 + resumen.json
    pgucc lotes                       estado de los lotes en disco
    pgucc pliegues [--vista V]        pliegues por sesión de la Parte 2 (contenedor trainer)
    pgucc entrenar [--rapido] [--vista V] [--modelo M]   compara modelos y elige el ganador (trainer)
    pgucc autenticidad [--vista V] [--modelo M] [-n N]   pruebas anti-fuga (trainer)
    pgucc robustez [--vista V] [-n N]  intervalos por bootstrap de sesiones + Wilcoxon (trainer)
    pgucc graficos                    PNG de los resultados de la Parte 2 (trainer)
    pgucc errores [--vista V] [--modelo M]  análisis de errores y métricas por evento (trainer)
    pgucc finalizar [--vista V]       reentrena el modelo elegido con todo el entrenamiento y lo guarda
    pgucc verificar-modelo [--vista V]   carga cada modelo final y comprueba sus predicciones
    pgucc evaluar-final [--vista V]   evaluación ÚNICA en el lote de prueba
    pgucc lstm [--vista V] [--ventanas N]   experimento LSTM con los mismos pliegues (contenedor lstm)
    pgucc umbrales-defensa [--extra CARPETA]   umbrales con margen de los modelos del defensor (trainer)
    pgucc reproducir (--lote L | CARPETA...) [--d4 CARPETA] --nombre N   modo observar sin VM (trainer)
    pgucc mitigacion CARPETA...       cuánto ataque llega a la víctima antes y después del bloqueo (mininet)
    pgucc evaluar-defensa --lote L    evaluación ÚNICA del defensor en vivo (trainer)
    pgucc escenario ARCHIVO [--defensa D]   corre un escenario de demo (YAML) y resume qué hizo el defensor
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


def _planear(args):
    """Planes de los lotes, sin tocar la red: cobertura y resumen por sesión."""
    import json
    import os

    from pgucc.nucleo import huella, plan
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    lotes = [args.lote] if args.lote else list(exp.lotes)
    huellas = {}
    for nombre in lotes:
        planes = plan.plan_lote(exp, topo, nombre)
        huellas[nombre] = [huella.huella(p) for p in planes]
        cob = plan.cobertura(planes)
        print("== lote {} ({} sesiones, {} s c/u)".format(nombre, len(planes), exp.duracion_s))
        print("   cobertura (sesiones por tipo): " +
              ", ".join("{}={}".format(t, cob.get(t, 0)) for t in exp.tipos_ataque))
        for p in planes:
            ats = " ".join("{}@{:.0f}-{:.0f}s".format(e.attack_type, e.inicio_s, e.fin_s)
                           for e in p.ataques()) or "(sin ataque)"
            fc = " +flash_crowd" if any(e.kind == plan.FLASH_CROWD for e in p.eventos) else ""
            print("   {}  {}{}".format(p.plan_id, ats, fc))
        if args.guardar:
            carpeta = os.path.join(args.guardar, nombre)
            os.makedirs(carpeta, exist_ok=True)
            for p, h in zip(planes, huellas[nombre]):
                with open(os.path.join(carpeta, p.plan_id + ".json"), "w") as f:
                    json.dump(dict(p.a_dict(), huella=h), f, indent=2)
            print("   planes guardados en " + carpeta)
    for ruta in args.contra or []:
        otro = composicion.experimento(ruta)
        for nombre in otro.lotes:
            huellas["{}:{}".format(ruta, nombre)] = [huella.huella(p) for p in plan.plan_lote(otro, topo, nombre)]
    cruzadas = huella.compartidas(huellas)
    print("huellas compartidas entre lotes{}: {}".format(
        " (incluidos los de {})".format(", ".join(args.contra)) if args.contra else "", len(cruzadas)))
    return 1 if cruzadas else 0


def _protegidos(p):
    """Servidores protegidos de un plan: los hosts víctima y los que sirven."""
    return sorted({h for h, r in p.roles.items() if r == "victim"} | {s.host for s in p.servidores})


def _correr(lote, p, exp, topo, origen="automatico", captura=True, defensa=None, guardar_en=None,
            protegidos=None):
    """Graba UNA sesión y, si salió completa y con captura, construye el
    maestro y la valida. Devuelve {session_id, estado, validacion, carpeta}.
    `defensa` = "observar" | "bloquear" (Parte 3): el defensor del controller
    actúa en la sesión; `guardar_en` = otro nombre de lote para la carpeta."""
    import time

    from pgucc.casos import sesion
    sid = sesion.session_id(p, time.time())
    d = None
    meta = {"session_id": sid, "origen": origen, "experimento_sha256": exp.sha256}
    if defensa:
        d = {"modo": defensa, "protegidos": protegidos or _protegidos(p)}
        meta.update(origen=origen if origen == "escenario" else "defensa", defensa_activa=True,
                    defensa_modo=defensa, protegidos=d["protegidos"])
    piezas = composicion.piezas_sesion(guardar_en or lote, sid, usar_captura=captura,
                                       topo=topo, duracion_s=p.duracion_s, defensa=d)
    print("sesión {} ({} s, {} eventos, {} ataques{}) ...".format(
        sid, p.duracion_s, len(p.eventos), len(p.ataques()),
        ", defensa {} (protegidos {})".format(defensa, ", ".join(d["protegidos"])) if d else ""),
        flush=True)
    r = sesion.ejecutar_sesion(p, topo, meta=meta, **piezas)
    print("{}: {} (lag máx {} s) -> {}".format(r.session_id, r.estado, r.lag_max_s, r.carpeta))
    out = {"session_id": sid, "estado": r.estado, "validacion": None, "carpeta": r.carpeta}
    if captura:
        _imprimir_captura(r.carpeta)
        if r.estado == sesion.COMPLETA:
            out["validacion"] = "ok" if _procesar_una(r.carpeta) else "rechazada"
    return out


def _sesion(args):
    """Corre UNA sesión de un lote (con pcap + port stats salvo --sin-captura)."""
    from mininet.log import setLogLevel

    from pgucc.casos import sesion
    from pgucc.nucleo import plan
    setLogLevel("warning")
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    p = plan.plan_lote(exp, topo, args.lote)[args.idx]
    origen = "automatico"
    if args.recortar:
        p = plan.recortar(p, args.recortar)
        origen = "recortada"            # la fusión la rechaza
    if args.defensa and args.sin_captura:
        print("--defensa necesita captura (el defensor escucha al colector)")
        return 2
    r = _correr(args.lote, p, exp, topo, origen, captura=not args.sin_captura,
                defensa=args.defensa, guardar_en=args.guardar_en)
    if args.sin_captura:
        return 0 if r["estado"] == sesion.COMPLETA else 1
    return 0 if r["validacion"] == "ok" else 1


def _limites(valores, lotes):
    out = {}
    for v in valores or []:
        nombre, _, n = v.partition("=")
        if nombre not in lotes or not n.isdigit():
            raise SystemExit("--limite debe ser LOTE=N con LOTE en {}: {}".format(list(lotes), v))
        out[nombre] = int(n)
    return out


def _generar(args):
    """Graba los lotes completos (reanudable) y, si se pide, los fusiona."""
    from mininet.log import setLogLevel

    from pgucc.casos import lote as L
    from pgucc.nucleo import huella, plan
    setLogLevel("warning")
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    nombres = args.lote or list(exp.lotes)
    limites = _limites(args.limite, exp.lotes)
    planes = {n: plan.plan_lote(exp, topo, n) for n in exp.lotes}
    cruzadas = huella.compartidas({n: [huella.huella(p) for p in ps] for n, ps in planes.items()})
    if cruzadas:
        print("los lotes comparten huellas {}: revisa las semillas".format(cruzadas))
        return 1
    repo = composicion.repositorio()
    t0 = __import__("time").time()
    for n in nombres:
        ps = planes[n][:limites[n]] if n in limites else planes[n]
        print("== lote {}: {} sesiones de {} s{}".format(
            n, len(ps), exp.duracion_s,
            ", defensa " + exp.lotes[n].defensa if exp.lotes[n].defensa else ""), flush=True)
        d = L.generar_lote(ps, exp.lotes[n], exp.sha256, repo,
                           lambda p, n=n: _correr(n, p, exp, topo, defensa=exp.lotes[n].defensa),
                           reintentos=args.reintentos,
                           log=lambda m: print(m, flush=True))
        print("== lote {}: {}/{} hechos".format(n, d["hechos"], d["n_planes"]), flush=True)
    print("generación terminada en {:.1f} min".format((__import__("time").time() - t0) / 60))
    if args.fusionar:
        args.nombre, args.lotes, args.forzar = args.fusionar, nombres, True
        return _fusionar(args)
    return 0


def _fusionar(args):
    import json

    from pgucc.casos import fusion
    from pgucc.nucleo.fusion import ErrorFusion
    exp = composicion.experimento(args.config)
    lotes = args.lotes or list(exp.lotes)
    roles = {n: exp.lotes[n].rol for n in lotes}
    try:
        r = fusion.fusionar(composicion.repositorio(), args.nombre, lotes, exp.sha256, roles,
                            forzar=args.forzar)
    except ErrorFusion as e:
        print("fusión: " + str(e))
        return 1
    print("dataset {}: {}".format(args.nombre, json.dumps(r["aceptadas_por_lote"])))
    for sid, m in sorted(r["sesiones_rechazadas"].items()):
        print("   rechazada {}: {}".format(sid, m))
    print("   filas descartadas: {}".format(r["filas_descartadas"]))
    for vista, por_lote in r["conteos"].items():
        for lote, c in por_lote.items():
            print("   {:8} {:13} filas {:6}  pos {:5}  neg {:6}  sesiones+ {:3} {}".format(
                vista, lote, c["filas"], c["positivos"], c["negativos"],
                c["sesiones_positivas"], "" if c["apta"] else "  AVISO: " + c["aviso"]))
    return 0


def _lotes(args):
    """Estado de los lotes en disco."""
    from pgucc.casos.lote import hecho
    from pgucc.nucleo import plan
    exp = composicion.experimento(args.config)
    topo = composicion.topologia(args.topologia)
    repo = composicion.repositorio()
    for n in exp.lotes:
        infos = repo.infos(n)
        ps = plan.plan_lote(exp, topo, n)
        hechos = [p.plan_id for p in ps
                  if hecho([i for i in infos if i.get("plan_id") == p.plan_id], exp.sha256,
                           "defensa" if exp.lotes[n].defensa else "automatico")]
        malas = [i for i in infos if i.get("validacion") != "ok"]
        print("== {}: {}/{} planes hechos, {} sesiones en disco ({} no válidas)".format(
            n, len(hechos), len(ps), len(infos), len(malas)))
        for i in malas:
            print("   {}  estado={} validación={}".format(i["session_id"], i.get("estado"),
                                                       i.get("validacion")))
    return 0


def _pliegues(args):
    """Pliegues externos (y, con --internos, los del ajuste) de cada vista,
    según config/modelado.yaml. Corre en el contenedor trainer (pandas)."""
    from pgucc.modelado import datos
    from pgucc.nucleo import pliegues as P
    pr = composicion.protocolo(args.protocolo)
    carpeta = composicion.carpeta_dataset(args.dataset or pr.dataset)
    print("dataset {}  lote {}  semilla {}  k_externo {}  k_interno {}".format(
        carpeta, pr.lote_entrenamiento, pr.semilla, pr.k_externo, pr.k_interno))
    malas = 0
    for v in args.vista or pr.vistas:
        df = datos.cargar_vista(carpeta, v, pr.lote_entrenamiento)
        c = datos.conteos_por_sesion(df)
        print("== {} ({} filas, {} positivos, {} sesiones, {} con positivos)".format(
            v, len(df), int(df["label"].sum()), len(c), sum(1 for f, p in c.values() if p)))
        try:
            externos = P.anidados(c, pr.k_externo, pr.k_interno, pr.semilla)
        except P.ErrorPliegues as e:
            print("   no se puede: {}".format(e))
            malas += 1
            continue
        grupos = [val for _, val, _ in externos]
        for i, r in enumerate(P.resumen(c, grupos)):
            print("   pliegue {}: {sesiones:2} sesiones ({sesiones_positivas} con positivos), "
                  "{filas:6} filas, {positivos:4} positivos".format(i + 1, **r))
            if args.internos:
                internos = [ival for _, ival in externos[i][2]]
                for j, ri in enumerate(P.resumen(c, internos)):
                    print("      interno {}: {sesiones:2} sesiones ({sesiones_positivas} con "
                          "positivos), {positivos:4} positivos".format(j + 1, **ri))
            if args.detalle:
                print("      " + " ".join(s.rsplit("-", 2)[0] for s in grupos[i]))
    return 1 if malas else 0


def _entrenar(args):
    """Compara los modelos del catálogo por vista con validación por sesión."""
    import time

    import json
    import os

    from pgucc.modelado import catalogo, datos, evaluacion
    from pgucc.nucleo import features
    pr = composicion.protocolo(args.protocolo)
    carpeta = composicion.carpeta_dataset(pr.dataset)
    columnas = None
    modo = "rapido" if args.rapido else "anidado"
    if args.features:
        columnas = [c.strip() for c in args.features.split(",") if c.strip()]
        malas = [c for c in columnas if c not in features.FEATURES]
        if malas or not columnas:
            print("features desconocidas {}; son {}".format(malas, ",".join(features.FEATURES)))
            return 2
        if not args.nombre:
            print("con --features hace falta --nombre (carpeta del experimento)")
            return 2
        modo = modo + "-" + args.nombre
        print("EXPERIMENTO: el modelo solo ve {}".format(", ".join(columnas)))
    siglas = args.modelo or catalogo.SIGLAS
    for s in siglas:
        if s not in catalogo.SIGLAS:
            print("modelo desconocido {}; son {}".format(s, " ".join(catalogo.SIGLAS)))
            return 2
    if "BASE" not in siglas:
        siglas = ["BASE"] + siglas            # la línea base va siempre
    t0 = time.time()
    print("modo {}: {}".format(modo, "parámetros por defecto" if args.rapido else
                               "ajuste anidado ({} pliegues externos x {} internos)".format(
                                   pr.k_externo, pr.k_interno)), flush=True)
    ganadores = {}
    for v in args.vista or pr.vistas:
        df = datos.cargar_vista(carpeta, v, pr.lote_entrenamiento)
        print("== {}: {} filas, {} positivos ({:.2%}), {} pliegues por sesión".format(
            v, len(df), int(df["label"].sum()), df["label"].mean(), pr.k_externo), flush=True)
        res, oof = evaluacion.evaluar(df, siglas, pr, log=lambda m: print(m, flush=True),
                                      columnas=columnas, anidado=not args.rapido)
        print(evaluacion.tabla(res).drop(columns=["balance"]).to_string(
            float_format=lambda x: "{:.3f}".format(x)))
        base = res["BASE"].get("detalle_por_pliegue", [])
        if base:
            print("   línea base por pliegue: " + ", ".join(base))
        g = evaluacion.elegir_ganador(res)
        r = res[g["ganador"]]
        print("   GANADOR {}: {} ({})".format(v, g["ganador"], g["motivo"]))
        if "params_finales_texto" in r:
            print("   hiperparámetros finales: {} | por pliegue: {}".format(
                r["params_finales_texto"], " ; ".join(r["params_por_pliegue"])))
        ganadores[v] = dict(g, umbral=r["umbral"], peor_pliegue=r["peor_pliegue"],
                            pr_auc=r["pr_auc"], en_umbral=r["en_umbral"],
                            fp_victima=r["fp_victima"],
                            params_finales=r.get("params_finales"))
        ruta = evaluacion.guardar(composicion.carpeta_modelos(pr.dataset), v, modo,
                                  res, oof, pr, extra={"features": columnas or
                                                       list(features.FEATURES),
                                                       "seleccion": g})
        print("   guardado en " + ruta, flush=True)
    destino = os.path.join(composicion.carpeta_modelos(pr.dataset), modo, "seleccion.json")
    previo = {}
    if os.path.exists(destino):
        with open(destino) as f:
            previo = json.load(f)
    previo.update(ganadores)
    with open(destino, "w") as f:
        json.dump(previo, f, indent=1, ensure_ascii=False, default=str)
    print("ganadores: " + ", ".join("{} {}".format(v, g["ganador"]) for v, g in sorted(previo.items())))
    print("total {:.1f} min".format((time.time() - t0) / 60))
    return 0


def _autenticidad(args):
    """Pruebas anti-fuga: modelo solo con metadatos y etiquetas desplazadas."""
    import json
    import os

    from pgucc.modelado import autenticidad, datos, evaluacion
    pr = composicion.protocolo(args.protocolo)
    carpeta = composicion.carpeta_dataset(pr.dataset)
    destino = os.path.join(composicion.carpeta_modelos(pr.dataset), "autenticidad")
    os.makedirs(destino, exist_ok=True)
    siglas = args.modelo or ["LR", "RF"]
    malas = 0
    for v in args.vista or pr.vistas:
        df = datos.cargar_vista(carpeta, v, pr.lote_entrenamiento)
        print("== {} (proporción de positivos {:.3f})".format(v, df["label"].mean()), flush=True)
        base = evaluacion.evaluar(df, ["BASE"], pr, log=lambda m: None)[0]["BASE"]["pr_auc"]
        print("   línea base con las features: PR-AUC {:.3f}".format(base))
        print(" 1) solo metadatos ({}):".format(", ".join(autenticidad.METADATOS)), flush=True)
        meta = autenticidad.solo_metadatos(df, ["BASE"] + siglas, pr,
                                           log=lambda m: print(m, flush=True))
        peor_meta = max(r["pr_auc"] for r in meta.values())
        fuga = peor_meta >= base
        print("   -> {}: el mejor modelo con metadatos da {:.3f} {} la línea base ({:.3f})".format(
            "POSIBLE FUGA" if fuga else "sin fuga", peor_meta, ">=" if fuga else "<", base))
        print(" 2) etiquetas desplazadas en el tiempo ({} corridas por modelo):".format(args.n),
              flush=True)
        desp = [autenticidad.etiquetas_desplazadas(df, s, pr, n=args.n,
                                                   log=lambda m: print(m, flush=True))
                for s in siglas]
        no_sig = [d["modelo"] for d in desp if d["p_valor"] >= 0.05]
        print("   -> {}".format("NO SIGNIFICATIVO: " + ", ".join(no_sig) if no_sig else
                                "todos significativos (p < 0,05)"))
        malas += fuga or bool(no_sig)
        ruta = os.path.join(destino, v + ".json")
        with open(ruta, "w") as f:
            json.dump({"vista": v, "protocolo_sha256": pr.sha256,
                       "proporcion_positivos": float(df["label"].mean()),
                       "pr_auc_base_features": base, "fuga_metadatos": fuga,
                       "metadatos": {s: {"pr_auc": r["pr_auc"], "pr_auc_por_pliegue":
                                         r["pr_auc_por_pliegue"]} for s, r in meta.items()},
                       "desplazadas": desp}, f, indent=1)
        print("   guardado en " + ruta, flush=True)
    return 1 if malas else 0


def _robustez(args):
    """Bootstrap por sesiones y Wilcoxon sobre los resultados del modo anidado."""
    import json
    import os
    import time

    import pandas as pd

    from pgucc.modelado import robustez
    pr = composicion.protocolo(args.protocolo)
    base = os.path.join(composicion.carpeta_modelos(pr.dataset), "anidado")
    destino = os.path.join(base, "robustez")
    os.makedirs(destino, exist_ok=True)
    for v in args.vista or pr.vistas:
        ruta = os.path.join(base, v + ".json")
        if not os.path.exists(ruta):
            print("{}: falta {} (corre antes `pgucc entrenar`)".format(v, ruta))
            return 1
        with open(ruta) as f:
            doc = json.load(f)
        oof = pd.read_csv(os.path.join(base, v + "_oof.csv.gz"))
        sel = doc["seleccion"]
        t0 = time.time()
        orden = sel["orden"] + (["LSTM"] if "LSTM" in doc["modelos"] else [])
        res = robustez.robustez(oof, orden, sel["ganador"], n=args.n, semilla=pr.semilla)
        print("== {}: ganador {} | {} re-muestreos de {} sesiones ({} con ataque) | {:.0f} s".format(
            v, sel["ganador"], res["n_bootstrap"], res["sesiones"], res["sesiones_con_positivos"],
            time.time() - t0), flush=True)
        print(robustez.texto(res, orden))
        empatados = [m for m in orden if m != sel["ganador"] and
                     res["modelos"][m]["dif_ganador"]["bajo"] <= 0 <= res["modelos"][m]["dif_ganador"]["alto"]]
        print("   indistinguibles del ganador en PR-AUC (IC de la diferencia cruza 0): {}".format(
            ", ".join(empatados) or "ninguno"), flush=True)
        res["indistinguibles"] = empatados
        with open(os.path.join(destino, v + ".json"), "w") as f:
            json.dump(res, f, indent=1, ensure_ascii=False)
    print("guardado en " + destino)
    return 0


def _errores(args):
    """Análisis de errores y métricas por evento sobre el modo anidado."""
    import json
    import os

    import pandas as pd

    from pgucc.modelado import datos, errores
    pr = composicion.protocolo(args.protocolo)
    base = os.path.join(composicion.carpeta_modelos(pr.dataset), "anidado")
    destino = os.path.join(base, "errores")
    os.makedirs(destino, exist_ok=True)
    pd.set_option("display.width", 200)
    f3 = lambda x: "{:.3f}".format(x)  # noqa: E731
    for v in args.vista or pr.vistas:
        with open(os.path.join(base, v + ".json")) as f:
            doc = json.load(f)
        oof = pd.read_csv(os.path.join(base, v + "_oof.csv.gz"))
        df = datos.cargar_vista(composicion.carpeta_dataset(pr.dataset), v, pr.lote_entrenamiento)
        t = errores.unir(oof, df)
        from pgucc.nucleo import protocolo as PR
        elegido = PR.elegido(v, doc["seleccion"]["ganador"], composicion.decisiones())
        m = args.modelo or elegido
        a = errores.analizar(t, m, doc["modelos"][m]["umbral"])
        e, fa = a["eventos"], a["falsas_alarmas"]
        print("== {} · {}{}: {}/{} ataques detectados ({:.0%}); latencia mediana {} s, p90 {} s, "
              "máx {} s".format(v, m, " (elegido)" if m == elegido else "",
                                e["detectados"], e["eventos"], e["frac_detectados"] or 0,
                                e["latencia_mediana_s"], e["latencia_p90_s"], e["latencia_max_s"]))
        print("   falsas alarmas: {} ventanas en {} episodios sobre {:.1f} h de puerto "
              "→ {:.1f} episodios/h ({:.2f} por puerto cada 5 min de sesión)".format(
                  fa["ventanas_fp"], fa["episodios_fp"], fa["horas_puerto"],
                  fa["episodios_fp_por_hora"], fa["episodios_fp_por_hora"] / 12))
        print("   por tipo de ataque:")
        print(pd.DataFrame(a["por_tipo"]).set_index("tipo")[
            ["ventanas", "recall_ventanas", "eventos", "frac_detectados", "latencia_mediana_s",
             "latencia_max_s"]].to_string(float_format=f3))
        print("   por tasa del atacante (rx_pps mediano del evento):")
        print(pd.DataFrame(a["por_tasa"]).set_index("tramo_pps")[
            ["eventos", "frac_detectados", "latencia_mediana_s", "latencia_max_s"]].to_string(
                float_format=f3))
        print("   falsas alarmas por rol:")
        print(pd.DataFrame(a["fp_por_rol"]).set_index("role").to_string(float_format=f3))
        print("   falsas alarmas por tipo de tráfico:")
        print(pd.DataFrame(a["fp_por_trafico"]).set_index("traffic_type").to_string(float_format=f3))
        if a["no_detectados"]:
            print("   ataques NO detectados:")
            for x in a["no_detectados"]:
                print("     {} {} {} {:.0f} s, {:.0f} pps".format(x["session_id"][:17], x["host"],
                                                                x["attack_type"], x["dur_s"],
                                                                x["rx_pps_mediano"]))
        umbrales = {s: r["umbral"] for s, r in doc["modelos"].items()}
        rm = errores.resumen_modelos(t, umbrales)
        a["todos_los_modelos"] = rm.reset_index().to_dict("records")
        print("   todos los modelos (eventos):")
        print(rm[["eventos", "frac_detectados", "latencia_mediana_s", "latencia_p90_s",
                  "latencia_max_s", "episodios_fp_por_hora"]].sort_values(
                      "frac_detectados", ascending=False).to_string(float_format=f3))
        nombre = v if not args.modelo else "{}_{}".format(v, m)
        with open(os.path.join(destino, nombre + ".json"), "w") as f:
            json.dump(a, f, indent=1, ensure_ascii=False, default=str)
    print("guardado en " + destino)
    return 0


def _carpeta_final(pr):
    import os
    return os.path.join(composicion.carpeta_modelos(pr.dataset), "final")


def _finalizar(args):
    import json
    import os

    from pgucc.modelado import artefactos, datos
    from pgucc.nucleo import protocolo as PR
    pr = composicion.protocolo(args.protocolo)
    decisiones = composicion.decisiones()
    base = os.path.join(composicion.carpeta_modelos(pr.dataset), "anidado")
    carpeta_ds = composicion.carpeta_dataset(pr.dataset)
    for v in args.vista or pr.vistas:
        with open(os.path.join(base, v + ".json")) as f:
            doc = json.load(f)
        regla = doc["seleccion"]["ganador"]
        m = args.modelo or PR.elegido(v, regla, decisiones)
        df = datos.cargar_vista(carpeta_ds, v, pr.lote_entrenamiento)
        ruta_csv = datos.ruta_vista(carpeta_ds, v)
        extra = {"ganador_regla": regla, "decision": decisiones.get(v),
                 "validacion_anidada": {k: doc["modelos"][m][k] for k in
                                        ("pr_auc", "peor_pliegue", "en_umbral", "fp_victima")}}
        pares = [(m, args.destino or v), ("BASE", v + "_BASE")]
        if args.modelo:
            pares = pares[:1]            # candidato suelto: no se toca la línea base
        if m == "LSTM":
            print("{}: el modelo elegido es la LSTM; se finaliza en su contenedor con "
                  "`./lab lstm pgucc lstm --vista {} --finalizar`".format(v, v))
            pares = pares[1:]
        for sigla, destino in pares:
            params = doc["modelos"][sigla].get("params_finales") or {}
            mod, meta = artefactos.finalizar(df, v, sigla, params, pr, ruta_csv,
                                             os.path.join(_carpeta_final(pr), destino),
                                             extra=extra if sigla == m else None)
            e = meta["validacion_con_params_finales"]
            print("{} {:4} {:30} umbral {:.6g} | validación con estos params: recall {:.3f} "
                  "precisión {:.3f} FPR {:.4f} | {:.1f} s{}".format(
                      v, sigla, meta["params_texto"], meta["umbral"], e["recall"], e["precision"],
                      e["fpr"], meta["t_entrenar_s"],
                      "  ({} por la línea base)".format(mod.descripcion()) if sigla == "BASE" else
                      ("  (decisión declarada; la regla daba {})".format(regla) if m != regla else "")),
                  flush=True)
    print("modelos en " + _carpeta_final(pr))
    return 0


def _verificar_modelo(args):
    import os

    from pgucc.modelado import artefactos
    pr = composicion.protocolo(args.protocolo)
    malos = 0
    for v in args.vista or pr.vistas:
        for nombre in (v, v + "_BASE"):
            carpeta = os.path.join(_carpeta_final(pr), nombre)
            try:
                ok, dif, meta = artefactos.verificar(carpeta)
            except Exception as e:      # noqa: BLE001 (se reporta cualquier fallo de carga)
                print("{:8} NO CARGA: {}".format(nombre, e))
                malos += 1
                continue
            print("{:8} {:4} carga OK; {} filas de control, diferencia máx {:.2e} -> {}".format(
                nombre, meta["modelo"], len(meta["control"]["puntaje"]), dif,
                "IGUAL" if ok else "DISTINTO"))
            malos += not ok
    return 1 if malos else 0


def _evaluar_final(args):
    import json
    import os
    import time

    from pgucc.modelado import artefactos, datos, final
    pr = composicion.protocolo(args.protocolo)
    carpeta_ds = composicion.carpeta_dataset(pr.dataset)
    for v in args.vista or pr.vistas:
        ruta = os.path.join(_carpeta_final(pr), v + "_prueba.json")
        historial = []
        if os.path.exists(ruta):
            with open(ruta) as f:
                previo = json.load(f)
            if not args.repetir:
                print("{}: ya se evaluó en el lote de prueba el {} con {}. La evaluación final se "
                      "hace UNA vez; para repetirla (p. ej. por un error de código) usa "
                      "--repetir \"motivo\" y quedará registrado.".format(
                          v, previo["evaluado"], previo["modelo"]))
                continue
            historial = previo.get("historial", []) + [{"evaluado": previo["evaluado"],
                                                       "modelo": previo["modelo"],
                                                       "pr_auc": previo["resultado"]["pr_auc"]}]
        modelo, meta = artefactos.cargar(os.path.join(_carpeta_final(pr), v))
        base, meta_b = artefactos.cargar(os.path.join(_carpeta_final(pr), v + "_BASE"))
        df = datos.cargar_vista(carpeta_ds, v, pr.lote_prueba)
        r = final.evaluar_final(df, modelo, meta, base, meta_b, semilla=pr.semilla)
        r.update(lote=pr.lote_prueba, evaluado=time.strftime("%Y-%m-%d %H:%M:%S"),
                 historial=historial, repeticion_motivo=args.repetir)
        with open(ruta, "w") as f:
            json.dump(r, f, indent=1, ensure_ascii=False, default=str)
        _imprimir_final(r)
    return 0


def _imprimir_final(r):
    m, b, val = r["resultado"], r["linea_base"], r["validacion"]
    e, fa = m["en_umbral"], m["falsas_alarmas"]
    print("== {} · {} ({}) en el lote de prueba: {} filas, {} positivas, {} sesiones ({} con ataque)".format(
        r["vista"], r["modelo"], r["params"], r["filas"], r["positivos"], r["sesiones"],
        r["sesiones_con_ataque"]))
    print("   PR-AUC {:.3f} [IC 95 % {:.3f}–{:.3f}]   línea base {:.3f} [{:.3f}–{:.3f}]   "
          "diferencia {:+.3f} [{:+.3f} a {:+.3f}]".format(
              m["pr_auc"], m["ic95"]["bajo"], m["ic95"]["alto"], b["pr_auc"], b["ic95"]["bajo"],
              b["ic95"]["alto"], r["dif_con_base"]["mediana"], r["dif_con_base"]["bajo"],
              r["dif_con_base"]["alto"]))
    print("   en el umbral: recall {:.3f} (validación {:.3f})  precisión {:.3f} (validación {:.3f})  "
          "FPR {:.4f} (validación {:.4f}, tope {:g})".format(
              e["recall"], val["recall"], e["precision"], val["precision"], e["fpr"], val["fpr"],
              0.01))
    ev = m["eventos"]
    print("   ataques detectados {}/{}  |  falsas alarmas: {} ventanas en {} episodios ({:.2f}/h de "
          "puerto), {} sobre la víctima".format(ev["detectados"], ev["eventos"], fa["ventanas_fp"],
                                               fa["episodios_fp"], fa["episodios_fp_por_hora"],
                                               m["fp_victima"]))
    for tipo, t in m["por_tipo"].items():
        print("     {:18} {}/{} ataques".format(tipo, t["detectados"], t["eventos"]))
    for x in m["no_detectados"]:
        print("     NO detectado: {} {} {} {:.0f} s a {:.0f} pps".format(
            x["session_id"][:10], x["host"], x["attack_type"], x["dur_s"], x["rx_pps_mediano"]))


def _lstm(args):
    """LSTM con los mismos pliegues y métricas; puesto frente a los modelos de sklearn."""
    import json
    import os

    import pandas as pd

    from pgucc.lstm import evaluacion as LE
    from pgucc.lstm import red as R
    from pgucc.modelado import datos, errores, evaluacion
    from pgucc.nucleo import protocolo as PR
    from pgucc.nucleo import seleccion
    pr = composicion.protocolo(args.protocolo)
    base = os.path.join(composicion.carpeta_modelos(pr.dataset), "anidado")
    destino = os.path.join(composicion.carpeta_modelos(pr.dataset), "lstm")
    os.makedirs(destino, exist_ok=True)
    config = dict(R.CONFIG, epocas=args.epocas)
    for v in args.vista or pr.vistas:
        with open(os.path.join(base, v + ".json")) as f:
            doc = json.load(f)
        df = datos.cargar_vista(composicion.carpeta_dataset(pr.dataset), v, pr.lote_entrenamiento)
        print("== {}: LSTM sobre secuencias de {} ventanas ({} s), {} épocas".format(
            v, args.ventanas, 2 * args.ventanas, config["epocas"]), flush=True)
        r, p = LE.evaluar(df, pr, n=args.ventanas, config=config, log=lambda m: print(m, flush=True))
        # Eventos y falsas alarmas por hora, igual que en `pgucc errores`.
        oof = pd.read_csv(os.path.join(base, v + "_oof.csv.gz"))
        oof["LSTM"] = p
        t = errores.unir(oof, df)
        doc["modelos"].pop("LSTM", None)
        umbrales = {s: m["umbral"] for s, m in doc["modelos"].items()}
        umbrales["LSTM"] = r["umbral"]
        ev = errores.resumen_modelos(t, umbrales)
        todos = dict(doc["modelos"], LSTM=r)
        g = seleccion.elegir({s: {"peor": m["peor_pliegue"], "fp_victima": m["fp_victima"],
                                  "ms": m.get("t_predecir_ms_por_1000", 0.0)}
                              for s, m in todos.items()})
        puesto = g["orden"].index("LSTM") + 1
        elegido = PR.elegido(v, doc["seleccion"]["ganador"], composicion.decisiones())
        filas = []
        for s in g["orden"]:
            m = todos[s]
            filas.append({"modelo": s, "peor pliegue": m["peor_pliegue"], "PR-AUC": m["pr_auc"],
                          "recall": m["en_umbral"]["recall"], "precisión": m["en_umbral"]["precision"],
                          "FP víctima": m["fp_victima"],
                          "ataques": "{}/{}".format(int(ev.loc[s, "detectados"]), int(ev.loc[s, "eventos"])),
                          "FA/h": ev.loc[s, "episodios_fp_por_hora"]})
        print(pd.DataFrame(filas).set_index("modelo").to_string(float_format=lambda x: "{:.3f}".format(x)))
        print("   LSTM queda en el puesto {} de {} por la regla (elegido hoy: {}){}".format(
            puesto, len(g["orden"]), elegido,
            "  -> 3.º o mejor: se revisa según el plan" if puesto <= 3 else ""), flush=True)
        r.update(puesto=puesto, de=len(g["orden"]), orden=g["orden"], elegido=elegido,
                 eventos=ev.loc["LSTM"].to_dict())
        with open(os.path.join(destino, v + ".json"), "w") as f:
            json.dump(r, f, indent=1, ensure_ascii=False, default=float)
        pd.DataFrame({"session_id": df["session_id"], "t_rel": df["t_rel"], "label": df["label"],
                      "LSTM": p}).to_csv(os.path.join(destino, v + "_oof.csv.gz"), index=False,
                                         compression="gzip")
        # Candidato más en los resultados del modo anidado (mismos pliegues): así
        # robustez, errores, gráficos y la decisión declarada la ven. La regla
        # (doc["seleccion"]) no se toca: se calculó solo con los de sklearn.
        doc["modelos"]["LSTM"] = dict(r, experimento=True, t_predecir_ms_por_1000=0.0)
        with open(os.path.join(base, v + ".json"), "w") as f:
            json.dump(doc, f, indent=1, ensure_ascii=False, default=float)
        oof.drop(columns=["LSTM"]).assign(LSTM=p).to_csv(os.path.join(base, v + "_oof.csv.gz"),
                                                         index=False, compression="gzip")
        if args.finalizar:
            if elegido == "LSTM":
                _finalizar_lstm(df, v, r, args.ventanas, config, pr)
            else:
                print("   --finalizar: en {} el modelo elegido es {}, no la LSTM; no se toca final/{}".format(
                    v, elegido, v))
    print("guardado en " + destino)
    return 0


def _finalizar_lstm(df, v, r, n, config, pr):
    """Entrena la LSTM con todo el lote de entrenamiento y la exporta para numpy."""
    import json
    import os
    import platform
    import time

    import numpy as np
    import torch

    from pgucc.lstm import numpy_red, red as R, secuencias
    from pgucc.modelado import artefactos, datos
    from pgucc.nucleo import features
    t0 = time.time()
    S = secuencias.construir(df, n)
    _, y, _ = datos.X_y_grupos(df)
    esc = secuencias.Escalador().ajustar(S)
    modelo = R.entrenar(esc.transformar(S), y, pr.semilla, config)
    m = numpy_red.desde_torch(modelo, esc)
    rng = np.random.RandomState(pr.semilla)
    idx = np.sort(np.r_[rng.choice(np.flatnonzero(y == 1), 20, replace=False),
                        rng.choice(np.flatnonzero(y == 0), 20, replace=False)])
    destino = os.path.join(_carpeta_final(pr), v)
    os.makedirs(destino, exist_ok=True)
    m.guardar(os.path.join(destino, "pesos.npz"))
    ruta_csv = datos.ruta_vista(composicion.carpeta_dataset(pr.dataset), v)
    meta = {
        "vista": v, "modelo": "LSTM", "tipo": "lstm_numpy", "nombre": "LSTM ({} ventanas)".format(n),
        "params": config, "params_texto": "oculta={oculta}, épocas={epocas}, lote={lote}, lr={lr}".format(**config),
        "ventanas": n, "umbral": r["umbral"], "regla": "alarma si puntaje >= umbral",
        "puntaje": "σ(LSTM sobre las últimas {} ventanas del puerto)".format(n),
        "features": list(features.FEATURES) + ["presente"],
        "entrenado_con": {"lote": pr.lote_entrenamiento, "filas": int(len(y)), "positivos": int(y.sum()),
                          "sesiones": int(df["session_id"].nunique())},
        "dataset": pr.dataset, "vista_csv_sha256": artefactos.sha256_archivo(ruta_csv),
        "protocolo_sha256": pr.sha256, "semilla": pr.semilla, "tope_fpr": pr.tope_fpr,
        "validacion_con_params_finales": r["en_umbral"],
        "versiones": {"python": platform.python_version(), "torch": torch.__version__,
                      "numpy": np.__version__, "sklearn": "no se usa"},
        "creado": time.strftime("%Y-%m-%d %H:%M:%S"), "t_entrenar_s": round(time.time() - t0, 1),
        "control": {"X": S[idx].tolist(), "puntaje": [float(x) for x in m.puntaje(S[idx])]},
        "decision": composicion.decisiones().get(v),
    }
    with open(os.path.join(destino, "modelo.json"), "w") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
    dif = float(np.max(np.abs(m.puntaje(S[idx]) - R.puntaje(modelo, esc.transformar(S[idx])))))
    print("   LSTM final de {} exportada a numpy en {} (umbral {:.4f}; numpy vs PyTorch: {:.1e})".format(
        v, destino, r["umbral"], dif), flush=True)


def _umbrales_defensa(args):
    """Umbral con margen (punto medio del hueco) de cada modelo que usa el
    defensor, con los puntajes fuera de pliegue del ENTRENAMIENTO."""
    import json
    import os

    import pandas as pd

    from pgucc.modelado import artefactos, datos
    from pgucc.nucleo import umbral as U
    pr = composicion.protocolo(args.protocolo)
    de = composicion.defensa()
    carpeta_final = _carpeta_final(pr)
    carpetas = {pol.modelo: v for v, pol in de.vistas.items()}
    for extra in args.extra or []:
        carpetas[extra] = extra.split("_")[0]
    out = {}
    print("{:8} {:5} {:>10} {:>10} {:>10} {:>10}   en entrenamiento (fuera de pliegue)".format(
        "carpeta", "mod.", "umbral", "margen", "bajo", "alto"))
    for carpeta, v in carpetas.items():
        _, meta = artefactos.cargar(os.path.join(carpeta_final, carpeta))
        df = datos.cargar_vista(composicion.carpeta_dataset(pr.dataset), v, pr.lote_entrenamiento)
        if meta.get("tipo") == "lstm_numpy":
            oof = pd.read_csv(os.path.join(composicion.carpeta_modelos(pr.dataset), "lstm", v + "_oof.csv.gz"))
            if not (oof["session_id"].to_numpy() == df["session_id"].to_numpy()).all():
                raise SystemExit("{}: los puntajes de la LSTM no coinciden con la vista".format(v))
            p, y = oof["LSTM"].to_numpy(), df["label"].to_numpy()
        else:
            p, y = artefactos.puntajes_fuera_de_pliegue(df, meta["modelo"], meta["params"], pr)
        r = U.umbral_con_margen(p, y, pr.tope_fpr)
        m = U.matriz(p, y, r["umbral"])
        out[carpeta] = dict(r, vista=v, modelo=meta["modelo"], umbral_modelo=meta["umbral"],
                            recall=m["recall"], precision=m["precision"], fpr=m["fpr"])
        print("{:8} {:5} {:>10.4g} {:>10.4g} {:>10} {:>10.4g}   recall {:.3f} precisión {:.3f} FPR {:.4f}".format(
            carpeta, meta["modelo"], meta["umbral"], r["umbral"],
            "-" if r["bajo"] is None else "{:.4g}".format(r["bajo"]), r["alto"],
            m["recall"], m["precision"], m["fpr"]), flush=True)
    destino = composicion.carpeta_defensa(pr.dataset)
    os.makedirs(destino, exist_ok=True)
    with open(os.path.join(destino, "umbrales.json"), "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print("guardado en " + os.path.join(destino, "umbrales.json"))
    return 0


def _leer_jsonl(ruta):
    import json
    with open(ruta) as f:
        return [json.loads(x) for x in f if x.strip()]


def _sesiones_de(args, pr):
    """Carpetas de sesión: las dadas, o las válidas de un lote."""
    import glob
    import json
    import os
    if args.carpetas:
        return args.carpetas
    out = []
    for c in sorted(glob.glob(os.path.join(composicion.DATOS, "lotes", args.lote, "sesiones", "*"))):
        try:
            with open(os.path.join(c, "validacion.json")) as f:
                if json.load(f).get("estado") != "ok":
                    continue
            with open(os.path.join(c, "sesion.json")) as f:
                s = json.load(f)
        except OSError:
            continue
        if s.get("estado") == "completa" and s.get("origen") in ("automatico", "defensa"):
            out.append(c)
    return out


def _reproducir(args):
    """Modo observar sin VM sobre sesiones grabadas."""
    import json
    import os

    from pgucc.defensa import detectores as D
    from pgucc.defensa import reproducir as R
    from pgucc.nucleo import defensa_config, defensa_eval
    from pgucc.nucleo.motor import Motor
    pr = composicion.protocolo(args.protocolo)
    de = composicion.defensa()
    if args.d4:
        vs = dict(de.vistas)
        vs["D4"] = vs["D4"]._replace(modelo=args.d4)
        de = de._replace(vistas=vs)
    de = de._replace(modo="observar")
    umbrales = D.leer_umbrales(os.path.join(composicion.carpeta_defensa(pr.dataset), "umbrales.json"))
    destino = os.path.join(composicion.carpeta_defensa(pr.dataset), "reproduccion", args.nombre)
    os.makedirs(destino, exist_ok=True)
    print("modelos: " + ", ".join("{} {}".format(v, p.modelo) for v, p in de.vistas.items()))
    evaluaciones = []
    for c in _sesiones_de(args, pr):
        with open(os.path.join(c, "sesion.json")) as f:
            ses = json.load(f)
        with open(os.path.join(c, "plan.json")) as f:
            plan = json.load(f)
        protegidos = {h for h, r in plan["roles"].items() if r == "victim"} | \
            {s["host"] for s in plan["servidores"]}
        dets = D.cargar(_carpeta_final(pr), de, umbrales)       # nuevos: la LSTM guarda historial
        eventos, registro = R.reproducir(_leer_jsonl(os.path.join(c, "port_stats.jsonl")), dets,
                                         Motor(de, protegidos))
        ev = defensa_eval.evaluar(eventos, _leer_jsonl(os.path.join(c, "etiquetas.jsonl")),
                                  plan["roles"], ses["fin_ts"])
        ev.update(session_id=ses["session_id"], protegidos_lista=sorted(protegidos), ventanas=len(registro))
        evaluaciones.append(ev)
        if args.comparar:
            _comparar_con_vivo(c, eventos, registro)
        a = ev["ataques"]
        print("{:36} ataques {:2} | detectados {:2} | bloqueados {:2} | falsos bloqueos {:2} | protegidos {:2}".format(
            ses["session_id"], len(a), sum(x["detectado"] for x in a), sum(x["bloqueado"] for x in a),
            len(ev["falsos_bloqueos"]), len(ev["protegidos"])), flush=True)
        with open(os.path.join(destino, ses["session_id"] + ".json"), "w") as f:
            json.dump({"evaluacion": ev, "eventos": eventos}, f, ensure_ascii=False)
    r = defensa_eval.resumen(evaluaciones)
    r.update(modelos={v: p.modelo for v, p in de.vistas.items()}, sesiones=len(evaluaciones))
    print("por vista:")
    for v, x in r["por_vista"].items():
        print("   {}  ataques {:3}  detectados {:3}  bloqueados {:3}  t detección mediana {} s (máx {})  "
              "t bloqueo mediana {} s (máx {})".format(
                  v, x["ataques"], x["detectados"], x["bloqueados"],
                  _f(x["t_deteccion_mediana_s"]), _f(x["t_deteccion_max_s"]),
                  _f(x["t_bloqueo_mediana_s"]), _f(x["t_bloqueo_max_s"])))
    print("falsos bloqueos por rol: {} | avisos sobre servidores protegidos: {}".format(
        r["falsos_bloqueos"] or "ninguno", r["protegidos"]))
    with open(os.path.join(destino, "resumen.json"), "w") as f:
        json.dump(r, f, indent=1, ensure_ascii=False)
    print("guardado en " + destino)
    return 0


def _comparar_con_vivo(carpeta, eventos, registro):
    """¿El defensor en vivo decidió lo mismo que la reproducción?"""
    import os
    ruta = os.path.join(carpeta, "decisiones.jsonl")
    if not os.path.exists(ruta):
        print("   (sin decisiones.jsonl: la sesión no tuvo defensor en vivo)")
        return
    vivo = _leer_jsonl(ruta)

    def clave(e):
        return (e["evento"], e["host"], e["vista"], round(float(e["ts"]), 3))
    ev_vivo = {clave(e) for e in vivo if e["tipo"] == "evento"}
    ev_rep = {clave(e) for e in eventos}
    pv = {(r["host"], round(float(r["ts"]), 3)): r["puntajes"] for r in vivo if r["tipo"] == "ventana"}
    dif = [max(abs(pv[(r["host"], round(float(r["ts"]), 3))][v] - r["puntajes"][v]) for v in r["puntajes"])
           for r in registro if (r["host"], round(float(r["ts"]), 3)) in pv]
    ms = sorted(x["ms"] for x in vivo if x["tipo"] == "ciclo")
    print("   vivo contra reproducción: eventos {} vivo / {} reproducción, {} iguales, {} solo en vivo, "
          "{} solo en reproducción | ventanas comparadas {} de {}, dif. máx de puntaje {:.1e} | "
          "ms por ciclo: mediana {:.1f}, máx {:.1f}".format(
              len(ev_vivo), len(ev_rep), len(ev_vivo & ev_rep), len(ev_vivo - ev_rep),
              len(ev_rep - ev_vivo), len(dif), len(registro), max(dif) if dif else float("nan"),
              ms[len(ms) // 2] if ms else float("nan"), ms[-1] if ms else float("nan")))


def _mitigacion(args):
    """Por ataque: paquetes enviados y llegados a la víctima, antes y después del
    primer bloqueo aplicado (decisiones.jsonl). Corre en mininet (dpkt)."""
    import json
    import os

    from pgucc.adaptadores.pcap_dpkt import LectorPcapDpkt
    from pgucc.nucleo import defensa_eval as DE
    from pgucc.nucleo import validacion as V
    lector = LectorPcapDpkt()
    salida = 0
    for c in args.carpetas:
        with open(os.path.join(c, "sesion.json")) as f:
            ses = json.load(f)
        with open(os.path.join(c, "plan.json")) as f:
            plan = json.load(f)
        victima_de = {e["evento_id"]: e["targets"][0] for e in plan["eventos"] if e.get("targets")}
        dec = _leer_jsonl(os.path.join(c, "decisiones.jsonl")) \
            if os.path.exists(os.path.join(c, "decisiones.jsonl")) else []
        reglas = [d for d in dec if d["tipo"] == "regla" and d["accion"] == "instalada"]
        vencidas = [d for d in dec if d["tipo"] == "regla" and d["accion"] == "vencida"]
        print("== {} (defensa {})".format(ses["session_id"], ses.get("defensa_modo", "no")))
        filas = []
        for iv in V.intervalos_ataque(_leer_jsonl(os.path.join(c, "etiquetas.jsonl"))):
            h, vict = ses["hosts"][iv["host"]], ses["hosts"][victima_de[iv["evento_id"]]]
            t_b = min((r["ts"] for r in reglas if r["host"] == iv["host"]
                       and iv["inicio"] - 2 <= r["ts"] <= iv["fin"]), default=None)
            env = lector.enviados(os.path.join(c, "pcap", h["iface"] + ".pcap"), h["mac"])
            lle = lector.enviados(os.path.join(c, "pcap", vict["iface"] + ".pcap"), h["mac"])
            m = DE.mitigacion(iv["inicio"], iv["fin"], t_b, env, lle, iv["attack_type"], vict["ip"])
            m.update(host=iv["host"], victima=victima_de[iv["evento_id"]], attack_type=iv["attack_type"],
                     t_bloqueo_s=None if t_b is None else round(t_b - iv["inicio"], 2))
            filas.append(m)
            print("   {:4} → {:4} {:18} bloqueo a {:>6} s | antes: {:6}/{:6} llegan ({:.0f} s) | "
                  "después: {:6}/{:6} llegan ({:.0f} s) | frenado en total {}".format(
                      m["host"], m["victima"], m["attack_type"],
                      "-" if m["t_bloqueo_s"] is None else m["t_bloqueo_s"],
                      m["llegados_antes"], m["enviados_antes"], m["segundos_antes"],
                      m["llegados_despues"], m["enviados_despues"], m["segundos_despues"],
                      "-" if m["frac_total_frenado"] is None else "{:.1%}".format(m["frac_total_frenado"])))
        for v in vencidas:
            print("   regla vencida: {} puerto {} proto {} tras {} s ({}), {} paquetes descartados".format(
                v["host"], v["port"], v.get("ip_proto") or "ip", v["duracion_s"], v["motivo"],
                v["paquetes_descartados"]))
        with open(os.path.join(c, "mitigacion.json"), "w") as f:
            json.dump({"ataques": filas, "reglas_vencidas": vencidas}, f, indent=1)
    return salida


def _evaluar_defensa(args):
    """Evaluación del defensor sobre lo que decidió EN VIVO (decisiones.jsonl),
    con mitigación (mitigacion.json) e intervalos por bootstrap de sesiones."""
    import json
    import os
    import time

    from pgucc.defensa import detectores as D
    from pgucc.defensa import reproducir as R
    from pgucc.nucleo import defensa_eval, defensa_resumen
    from pgucc.nucleo.motor import Motor
    pr = composicion.protocolo(args.protocolo)
    destino = os.path.join(composicion.carpeta_defensa(pr.dataset), "evaluacion_" + args.lote + ".json")
    historial = []
    if os.path.exists(destino):
        with open(destino) as f:
            previo = json.load(f)
        if not args.repetir:
            print("ya se evaluó el lote {} el {}. La evaluación del defensor se hace UNA vez; para "
                  "repetirla usa --repetir \"motivo\" (queda registrado).".format(args.lote, previo["evaluado"]))
            return 1
        historial = previo.get("historial", []) + [{"evaluado": previo["evaluado"],
                                                   "total": previo["por_vista"]["total"]}]
    de = composicion.defensa()
    umbrales = D.leer_umbrales(os.path.join(composicion.carpeta_defensa(pr.dataset), "umbrales.json"))
    sesiones, consistencia = [], []
    carpetas = _sesiones_de(args, pr)
    if not carpetas:
        print("no hay sesiones válidas en el lote {}".format(args.lote))
        return 1
    for c in carpetas:
        with open(os.path.join(c, "sesion.json")) as f:
            ses = json.load(f)
        with open(os.path.join(c, "plan.json")) as f:
            plan = json.load(f)
        dec = _leer_jsonl(os.path.join(c, "decisiones.jsonl"))
        vivos = [d for d in dec if d["tipo"] == "evento"]
        etiq = _leer_jsonl(os.path.join(c, "etiquetas.jsonl"))
        ev = defensa_eval.evaluar(vivos, etiq, plan["roles"], ses["fin_ts"])
        mit = None
        if os.path.exists(os.path.join(c, "mitigacion.json")):
            with open(os.path.join(c, "mitigacion.json")) as f:
                mit = json.load(f)["ataques"]
        sesiones.append({"session_id": ses["session_id"], "evaluacion": ev, "mitigacion": mit,
                         "dur_s": ses["fin_ts"] - ses["inicio_ts"],
                         "reglas": sum(1 for d in dec if d["tipo"] == "regla" and d["accion"] == "instalada"),
                         "errores": [d for d in dec if d["tipo"] == "error"],
                         "ms_ciclo": [d["ms"] for d in dec if d["tipo"] == "ciclo"]})
        # Control: ¿la reproducción decide lo mismo que el defensor en vivo? Se
        # reproduce con los modelos que el defensor USÓ en esa sesión (línea
        # "inicio" de decisiones.jsonl), no con la configuración actual.
        protegidos = ses.get("protegidos") or sorted({h for h, r in plan["roles"].items() if r == "victim"})
        ini = next((d for d in dec if d["tipo"] == "inicio"), None)
        de_s = de
        if ini:
            vs = {v: p._replace(modelo=ini["modelos"][v]["carpeta"]) for v, p in de.vistas.items()
                  if v in ini["modelos"]}
            de_s = de._replace(vistas=vs, modo=ini["modo"])
        rep, _ = R.reproducir(_leer_jsonl(os.path.join(c, "port_stats.jsonl")),
                              D.cargar(_carpeta_final(pr), de_s, umbrales), Motor(de_s, protegidos))
        k = lambda e: (e["evento"], e["host"], e["vista"], round(float(e["ts"]), 3))  # noqa: E731
        a, b = {k(e) for e in vivos}, {k(e) for e in rep}
        consistencia.append({"session_id": ses["session_id"], "vivo": len(a), "reproduccion": len(b),
                             "iguales": len(a & b)})
        at = ev["ataques"]
        print("{:30} ataques {:2} | bloqueados {:2} | falsos bloqueos {} | reglas {:2} | vivo=rep {} | "
              "mitigación {}".format(ses["session_id"], len(at), sum(x["bloqueado"] for x in at),
                                      len(ev["falsos_bloqueos"]), sesiones[-1]["reglas"],
                                      "sí" if a == b else "NO ({}/{})".format(len(a & b), len(a | b)),
                                      "sí" if mit is not None else "FALTA (pgucc mitigacion)"), flush=True)
    r = defensa_resumen.con_intervalos(sesiones, n=args.n, semilla=pr.semilla)
    ms = sorted(x for s in sesiones for x in s["ms_ciclo"])
    r.update(lote=args.lote, evaluado=time.strftime("%Y-%m-%d %H:%M:%S"), historial=historial,
             repeticion_motivo=args.repetir, consistencia=consistencia,
             modelos={v: p.modelo for v, p in de.vistas.items()},
             errores_defensor=sum(len(s["errores"]) for s in sesiones),
             ms_ciclo={"mediana": ms[len(ms) // 2] if ms else None, "max": ms[-1] if ms else None},
             sesiones_detalle=[{k2: s[k2] for k2 in ("session_id", "evaluacion", "mitigacion", "reglas")}
                               for s in sesiones])
    _imprimir_defensa(r)
    with open(destino, "w") as f:
        json.dump(r, f, indent=1, ensure_ascii=False, default=str)
    print("guardado en " + destino)
    return 0


def _imprimir_defensa(r):
    ic = r["ic95"]

    def rango(v, k, pct=False):
        x = ic.get(v, {}).get(k)
        if not x:
            return ""
        return " [{:.0%}–{:.0%}]".format(x["bajo"], x["alto"]) if pct else " [{:.1f}–{:.1f}]".format(x["bajo"], x["alto"])
    print("== defensor en vivo, lote {}: {} sesiones, {} ataques, modelos {}".format(
        r["lote"], r["sesiones"], r["ataques"], r["modelos"]))
    for v, x in r["por_vista"].items():
        print("   {:5} ataques {:3} | detectados {:.0%} | bloqueados {:.0%}{} | t detección mediana {} s (p90 {}) | "
              "t bloqueo mediana {} s{} (p90 {}, máx {}) | ya bloqueados {} | bloqueados por otra vista {}".format(
                  v, x["ataques"], x["frac_detectados"] or 0, x["frac_bloqueados"] or 0,
                  rango(v, "frac_bloqueados", True), _f(x["t_deteccion_mediana_s"]), _f(x["t_deteccion_p90_s"]),
                  _f(x["t_bloqueo_mediana_s"]), rango(v, "t_bloqueo_mediana_s"), _f(x["t_bloqueo_p90_s"]),
                  _f(x["t_bloqueo_max_s"]), x["ya_bloqueados"], x["bloqueo_de_otra_vista"]))
    m = r.get("mitigacion")
    if m:
        print("   mitigación: llega a la víctima {:.1%}{} del ataque ({} de {} paquetes); tras el bloqueo "
              "{:.3%} ({} de {})".format(m["frac_llega_total"], rango("total", "frac_llega_total", True),
                                          m["llegados"], m["enviados"], m["frac_llega_tras_bloqueo"] or 0,
                                          m["llegados_tras_bloqueo"], m["enviados_tras_bloqueo"]))
    fb = r["falsos_bloqueos"]
    print("   falsos bloqueos: {} ({} sobre legítimos) en {:.1f} h de puerto → {:.2f}/h{} | por rol {} | "
          "avisos sobre servidores protegidos {} ({} durante un ataque)".format(
              fb["total"], fb["sobre_legitimos"], fb["horas_puerto"], fb["por_hora_puerto"],
              rango("total", "falsos_por_hora"), fb["por_rol"] or "ninguno", r["protegidos"]["avisos"],
              r["protegidos"]["durante_ataque"]))
    ok = sum(1 for c in r["consistencia"] if c["vivo"] == c["reproduccion"] == c["iguales"])
    print("   vivo = reproducción en {}/{} sesiones | errores del defensor {} | ms por ciclo: mediana {}, máx {}".format(
        ok, len(r["consistencia"]), r["errores_defensor"], r["ms_ciclo"]["mediana"], r["ms_ciclo"]["max"]))


def _escenario(args):
    """Corre un escenario YAML con captura y defensor, y resume lo que pasó."""
    import hashlib
    import json
    import os
    import types

    from mininet.log import setLogLevel

    from pgucc.adaptadores import yaml_archivo
    from pgucc.nucleo import escenario as ES
    setLogLevel("warning")
    topo = composicion.topologia(args.topologia)
    with open(args.archivo, "rb") as f:
        crudo = f.read()
    e = ES.desde_dict(yaml_archivo.yaml.safe_load(crudo), topo)
    if args.defensa:
        e["defensa"] = None if args.defensa == "ninguna" else args.defensa
    p = e["plan"]
    print("== escenario {}: {}".format(p.plan_id, e["descripcion"]))
    for ev in p.eventos:
        print("   {:>5.0f}–{:<5.0f} s  {:12} {} → {}{}".format(
            ev.inicio_s, ev.fin_s, ev.attack_type or ev.traffic_type, ",".join(ev.sources), ev.targets[0],
            "  ({:.0f} pps)".format(ev.rate_pps) if ev.rate_pps else ""))
    print("   defensa: {} · servidores protegidos: {}".format(e["defensa"] or "ninguna", ", ".join(e["protegidos"])))
    exp = types.SimpleNamespace(sha256=hashlib.sha256(crudo).hexdigest())
    r = _correr("escenarios", p, exp, topo, origen="escenario", captura=True,
                defensa=e["defensa"], protegidos=e["protegidos"])
    c = r["carpeta"]
    ruta = os.path.join(c, "decisiones.jsonl")
    if e["defensa"] and os.path.exists(ruta):
        with open(os.path.join(c, "sesion.json")) as f:
            t0 = json.load(f)["inicio_ts"]
        dec = _leer_jsonl(ruta)
        print("== qué hizo el defensor ({}):".format(e["defensa"]))
        for d in dec:
            if d["tipo"] == "evento" and d["evento"] in ("bloqueo", "protegido"):
                print("   {:>6.1f} s  {:9} {:4} {} {}".format(
                    d["ts"] - t0, d["evento"].upper(), d["host"], d["vista"],
                    d.get("protocolos", "") if d["evento"] == "bloqueo" else "(servidor protegido: no se bloquea)"))
        if not any(d["tipo"] == "evento" and d["evento"] == "bloqueo" for d in dec):
            print("   ningún bloqueo")
        _mitigacion(types.SimpleNamespace(carpetas=[c]))
    _legitimos_escenario(c, p)
    print("sesión en " + c)
    return 0


def _legitimos_escenario(carpeta, p):
    """¿Los usuarios legítimos siguieron funcionando? Paquetes por segundo de cada
    cliente legítimo que LLEGAN a su servidor, antes, durante y después de los ataques."""
    import json
    import os

    from pgucc.adaptadores.pcap_dpkt import LectorPcapDpkt
    with open(os.path.join(carpeta, "sesion.json")) as f:
        ses = json.load(f)
    t0 = ses["inicio_ts"]
    ataques = [(e.inicio_s, e.fin_s) for e in p.ataques()]
    if ataques:
        tramos = [("antes", 0, min(a for a, _ in ataques)), ("durante", min(a for a, _ in ataques),
                  max(b for _, b in ataques)), ("después", max(b for _, b in ataques), p.duracion_s)]
    else:
        tramos = [("toda la sesión", 0, p.duracion_s)]
    lector = LectorPcapDpkt()
    print("== usuarios legítimos: paquetes/s que llegan a su servidor")
    for e in p.eventos:
        if e.attack_type:
            continue
        dest = ses["hosts"][e.targets[0]]
        for h in e.sources:
            pk = lector.enviados(os.path.join(carpeta, "pcap", dest["iface"] + ".pcap"), ses["hosts"][h]["mac"])
            partes = []
            for nombre, a, b in tramos:
                a, b = max(a, e.inicio_s), min(b, e.fin_s)
                if b - a < 2:
                    continue
                n = sum(1 for x in pk if a <= x.ts - t0 < b)
                partes.append("{} {:.1f}".format(nombre, n / (b - a)))
            print("   {:4} {:12} → {:4} {}".format(h, e.traffic_type, e.targets[0], " · ".join(partes)))


def _f(x):
    return "-" if x is None else "{:.1f}".format(x)


def _graficos(args):
    import os

    from pgucc.modelado import graficos
    pr = composicion.protocolo(args.protocolo)
    carpeta = composicion.carpeta_modelos(pr.dataset)
    res = graficos.Resultados(carpeta, composicion.carpeta_dataset(pr.dataset),
                              composicion.decisiones())
    destino = os.path.join(carpeta, "graficos")
    for r in graficos.exportar_todo(res, composicion.carpeta_dataset(pr.dataset), destino,
                                    pr.tope_fpr):
        print(r)
    import glob
    import json
    for ruta in sorted(glob.glob(os.path.join(composicion.carpeta_defensa(pr.dataset), "evaluacion_*.json"))):
        with open(ruta) as f:
            for r in graficos.exportar_defensa(json.load(f), destino):
                print(r)
    return 0


def _imprimir_captura(carpeta):
    import json
    import os
    try:
        with open(os.path.join(carpeta, "captura.json")) as f:
            c = json.load(f)
    except (OSError, ValueError) as e:
        print("captura: sin captura.json ({})".format(e))
        return False
    ps = c.get("port_stats", {})
    pc = c.get("pcap", {})
    print("captura: {} | port_stats {} ({} líneas, {} puertos) | pcap {} "
          "(descartes del kernel: {})".format(
              c.get("estado"), "ok" if ps.get("ok") else "MAL", ps.get("lineas"),
              len(ps.get("puertos", {})), "ok" if pc.get("ok") else "MAL",
              pc.get("descartados_kernel")))
    for iface, p in sorted(ps.get("puertos", {}).items()):
        if not p.get("ok"):
            print("   {}: {}".format(iface, p))
    for e in c.get("errores", []):
        print("   error: " + e)
    return c.get("estado") == "ok"


def _procesar_una(carpeta):
    """maestro.csv + validacion.json de una sesión. True si quedó `ok`."""
    from pgucc.casos import maestro, validar
    alm = composicion.almacen_sesion(carpeta)
    try:
        try:
            m = maestro.construir_maestro(alm)
            print("maestro: {filas} filas ({ventanas} ventanas x {puertos} puertos), "
                  "{con_ataque} con ataque, {con_victima} con víctima, "
                  "{transiciones} transiciones, {muestreo_malo} con muestreo malo".format(**m))
        except (OSError, ValueError) as e:
            print("maestro: no se pudo construir: {}".format(e))
        v = validar.validar_sesion(alm, composicion.lector_pcap())
    finally:
        alm.cerrar()
    print("validación: {}".format(v["estado"].upper()))
    for e in v["eventos"]:
        print("   {:4} {:4} {:18} {:6.1f} s  nominal {:>7} pps  real {:>8} pps  "
              "({}x)  cobertura {}{}{}".format(
                  e["evento_id"], e["host"], e["attack_type"], e["dur_s"], e["rate_pps"],
                  e["pps_real"], e["ratio_real_nominal"], e["cobertura"],
                  "  spoofed {}".format(e["frac_spoofed"]) if e["frac_spoofed"] is not None
                  and e["attack_type"] == "syn_flood_spoofed" else "",
                  "  <- " + ",".join(e["problemas"]) if e["problemas"] else ""))
    if v["residuo_por_host"]:
        print("   residuo fuera de etiqueta: {}".format(v["residuo_por_host"]))
    for m in v["motivos"]:
        print("   motivo: " + m)
    return v["estado"] == "ok"


def _procesar(args):
    malas = [c for c in args.carpetas if not _procesar_una(c)]
    return 1 if malas else 0


def _revisar_captura(args):
    return 0 if _imprimir_captura(args.carpeta) else 1


def parser():
    p = argparse.ArgumentParser(prog="pgucc")
    sub = p.add_subparsers(dest="comando", required=True)

    r = sub.add_parser("red", help="levantar la red Mininet")
    r.add_argument("--pingall", action="store_true", help="probar conectividad y salir")
    r.add_argument("--topologia", help="YAML de la red (por defecto $PGUCC_TOPOLOGIA)")
    r.add_argument("--controlador", help="host del controlador (por defecto $PGUCC_CONTROLADOR)")
    r.set_defaults(func=_red)

    pl = sub.add_parser("planear", help="mostrar los planes de los lotes (sin red)")
    pl.add_argument("--config", help="experimento (por defecto $PGUCC_EXPERIMENTO)")
    pl.add_argument("--topologia")
    pl.add_argument("--lote", help="solo este lote")
    pl.add_argument("--guardar", metavar="DIR", help="escribir cada plan como JSON en DIR/<lote>/")
    pl.add_argument("--contra", action="append", metavar="CONFIG",
                    help="comprobar también que no se repiten planes de otro experimento")
    pl.set_defaults(func=_planear)

    se = sub.add_parser("sesion", help="correr una sesión de un lote")
    se.add_argument("--lote", required=True)
    se.add_argument("--idx", type=int, required=True)
    se.add_argument("--sin-captura", action="store_true", help="sin pcap ni port stats")
    se.add_argument("--recortar", type=int, metavar="S", help="solo los primeros S segundos (prueba)")
    se.add_argument("--defensa", choices=["observar", "bloquear"],
                    help="activar el defensor del controller en esta sesión (Parte 3)")
    se.add_argument("--guardar-en", metavar="LOTE",
                    help="guardar la sesión en datos/lotes/LOTE (no ensucia el lote del plan)")
    se.add_argument("--config")
    se.add_argument("--topologia")
    se.set_defaults(func=_sesion)

    ge = sub.add_parser("generar", help="grabar los lotes completos (reanudable)")
    ge.add_argument("--lote", action="append", help="solo este lote (repetible)")
    ge.add_argument("--limite", action="append", metavar="LOTE=N",
                    help="solo los primeros N planes de LOTE (corrida corta)")
    ge.add_argument("--reintentos", type=int, default=1)
    ge.add_argument("--fusionar", metavar="NOMBRE", help="al terminar, fusionar en este dataset")
    ge.add_argument("--config")
    ge.add_argument("--topologia")
    ge.set_defaults(func=_generar)

    fu = sub.add_parser("fusionar", help="armar el dataset (maestro + D1–D4) con las sesiones válidas")
    fu.add_argument("--nombre", required=True)
    fu.add_argument("--lotes", nargs="+")
    fu.add_argument("--forzar", action="store_true", help="reemplazar si ya existe")
    fu.add_argument("--config")
    fu.set_defaults(func=_fusionar)

    lo = sub.add_parser("lotes", help="estado de los lotes en disco")
    lo.add_argument("--config")
    lo.add_argument("--topologia")
    lo.set_defaults(func=_lotes)

    pg = sub.add_parser("pliegues", help="pliegues por sesión de la Parte 2 (trainer)")
    pg.add_argument("--vista", action="append", help="solo esta vista (repetible)")
    pg.add_argument("--dataset", help="por defecto el de config/modelado.yaml")
    pg.add_argument("--internos", action="store_true", help="mostrar también los pliegues internos")
    pg.add_argument("--detalle", action="store_true", help="listar las sesiones de cada pliegue")
    pg.add_argument("--protocolo", help="por defecto $PGUCC_PROTOCOLO o config/modelado.yaml")
    pg.set_defaults(func=_pliegues)

    en = sub.add_parser("entrenar", help="comparar modelos por vista (trainer)")
    en.add_argument("--rapido", action="store_true",
                    help="sin ajuste de hiperparámetros (por defecto: ajuste anidado)")
    en.add_argument("--vista", action="append", help="solo esta vista (repetible)")
    en.add_argument("--modelo", action="append", help="solo este modelo (repetible); BASE va siempre")
    en.add_argument("--features", help="experimento: solo estas features, separadas por coma")
    en.add_argument("--nombre", help="nombre del experimento (con --features)")
    en.add_argument("--protocolo")
    en.set_defaults(func=_entrenar)

    au = sub.add_parser("autenticidad", help="pruebas anti-fuga por vista (trainer)")
    au.add_argument("--vista", action="append")
    au.add_argument("--modelo", action="append", help="modelos a probar (por defecto LR y RF)")
    au.add_argument("-n", type=int, default=30, help="corridas con etiquetas desplazadas")
    au.add_argument("--protocolo")
    au.set_defaults(func=_autenticidad)

    rb = sub.add_parser("robustez", help="intervalos por bootstrap de sesiones y Wilcoxon (trainer)")
    rb.add_argument("--vista", action="append")
    rb.add_argument("-n", type=int, default=2000, help="re-muestreos de sesiones")
    rb.add_argument("--protocolo")
    rb.set_defaults(func=_robustez)

    er = sub.add_parser("errores", help="análisis de errores y métricas por evento (trainer)")
    er.add_argument("--vista", action="append")
    er.add_argument("--modelo", help="por defecto, el ganador de cada vista")
    er.add_argument("--protocolo")
    er.set_defaults(func=_errores)

    fi = sub.add_parser("finalizar", help="reentrena el modelo elegido de cada vista y lo guarda")
    fi.add_argument("--vista", action="append")
    fi.add_argument("--modelo", help="finalizar este modelo en vez del elegido (un candidato)")
    fi.add_argument("--destino", help="carpeta en final/ (con --modelo), p. ej. D4_KNN")
    fi.add_argument("--protocolo")
    fi.set_defaults(func=_finalizar)

    vm = sub.add_parser("verificar-modelo", help="carga los modelos finales y verifica sus predicciones")
    vm.add_argument("--vista", action="append")
    vm.add_argument("--protocolo")
    vm.set_defaults(func=_verificar_modelo)

    ef = sub.add_parser("evaluar-final", help="evaluación ÚNICA en el lote de prueba")
    ef.add_argument("--vista", action="append")
    ef.add_argument("--repetir", metavar="MOTIVO", help="repetir una evaluación ya hecha (queda registrado)")
    ef.add_argument("--protocolo")
    ef.set_defaults(func=_evaluar_final)

    ls = sub.add_parser("lstm", help="experimento LSTM (contenedor lstm)")
    ls.add_argument("--vista", action="append")
    ls.add_argument("--ventanas", type=int, default=8, help="largo de la secuencia (ventanas de 2 s)")
    ls.add_argument("--epocas", type=int, default=12)
    ls.add_argument("--finalizar", action="store_true",
                    help="además, entrenar con todo y exportar a numpy en final/<vista>/")
    ls.add_argument("--protocolo")
    ls.set_defaults(func=_lstm)

    ud = sub.add_parser("umbrales-defensa", help="umbrales con margen para el defensor (trainer)")
    ud.add_argument("--extra", action="append", help="otra carpeta de final/ (p. ej. D4_KNN)")
    ud.add_argument("--protocolo")
    ud.set_defaults(func=_umbrales_defensa)

    rp = sub.add_parser("reproducir", help="modo observar sin VM sobre sesiones grabadas (trainer)")
    rp.add_argument("carpetas", nargs="*")
    rp.add_argument("--lote", help="todas las sesiones válidas de este lote")
    rp.add_argument("--d4", help="carpeta de final/ para D4 (p. ej. D4_KNN)")
    rp.add_argument("--nombre", required=True, help="carpeta de salida en defensa/reproduccion/")
    rp.add_argument("--comparar", action="store_true",
                    help="comparar con lo que decidió el defensor en vivo (decisiones.jsonl)")
    rp.add_argument("--protocolo")
    rp.set_defaults(func=_reproducir)

    mi = sub.add_parser("mitigacion", help="ataque que llega a la víctima antes/después del bloqueo (mininet)")
    mi.add_argument("carpetas", nargs="+")
    mi.set_defaults(func=_mitigacion)

    ed = sub.add_parser("evaluar-defensa", help="evaluación ÚNICA del defensor en vivo (trainer)")
    ed.add_argument("--lote", required=True)
    ed.add_argument("carpetas", nargs="*", help=argparse.SUPPRESS)
    ed.add_argument("-n", type=int, default=2000, help="re-muestreos de sesiones")
    ed.add_argument("--repetir", metavar="MOTIVO")
    ed.add_argument("--protocolo")
    ed.set_defaults(func=_evaluar_defensa)

    es = sub.add_parser("escenario", help="correr un escenario de demo (YAML) con el defensor")
    es.add_argument("archivo")
    es.add_argument("--defensa", choices=["bloquear", "observar", "ninguna"],
                    help="por defecto, la del archivo")
    es.add_argument("--topologia")
    es.set_defaults(func=_escenario)

    gr = sub.add_parser("graficos", help="PNG de los resultados de la Parte 2 (trainer)")
    gr.add_argument("--protocolo")
    gr.set_defaults(func=_graficos)

    pr = sub.add_parser("procesar", help="maestro.csv + validación contra pcap de sesiones grabadas")
    pr.add_argument("carpetas", nargs="+")
    pr.set_defaults(func=_procesar)

    rc = sub.add_parser("revisar-captura", help="resumen de captura.json de una sesión")
    rc.add_argument("carpeta")
    rc.set_defaults(func=_revisar_captura)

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
