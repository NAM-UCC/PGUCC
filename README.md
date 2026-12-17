# PGUCC

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25341861.svg)](https://doi.org/10.5281/zenodo.25341861)

Laboratorio SDN (Ryu + Mininet + Open vSwitch, todo en Docker) para generar un
dataset etiquetado de tráfico normal y de ataques DDoS, entrenar modelos de ML
y defender la red desde el controlador. Facultad de Ingeniería, Universidad
Cooperativa de Colombia, Cali.

Guía paso a paso con todos los comandos: [`GUIA.md`](GUIA.md).

Se construye por partes. Parte 1 (datos): [`docs/PLAN_PARTE1.md`](docs/PLAN_PARTE1.md), terminada.
Parte 2 (modelos): [`docs/PLAN_PARTE2.md`](docs/PLAN_PARTE2.md), construida.
Parte 3 (defensor): [`docs/PLAN_PARTE3.md`](docs/PLAN_PARTE3.md), terminada.
Arquitectura: [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).
Formato de los datos: [`docs/CONTRATO_DATOS.md`](docs/CONTRATO_DATOS.md).
Errores, equivocaciones y hallazgos: [`docs/BITACORA_ERRORES.md`](docs/BITACORA_ERRORES.md).

## Requisitos

Docker con Compose v2 y Python 3 en el anfitrión (solo para `./lab test`).

## Uso

```bash
./lab up            # construye y levanta controller + mininet
./lab pingall       # verifica la red: debe decir 0 % de pérdida (132/132)
./lab shell         # bash en mininet; ahí: pgucc red  → CLI de Mininet
./lab down          # apaga todo

docker compose run --rm --no-deps mininet pgucc planear   # ver los planes de los lotes
docker compose exec mininet pgucc sesion --lote prueba --idx 1 [--sin-captura] [--recortar 60]
docker compose exec mininet pgucc revisar-captura datos/lotes/prueba/sesiones/<id>
docker compose exec mininet pgucc procesar datos/lotes/prueba/sesiones/<id>   # maestro + validación

# generar el dataset (reanudable: relanzar sigue por lo que falta)
docker compose exec mininet pgucc generar --fusionar dataset-v1          # todo (~3,5 h)
docker compose exec mininet pgucc generar --limite entrenamiento=4 --limite prueba=2 --fusionar corta
docker compose exec mininet pgucc lotes                                  # estado en disco
docker compose exec mininet pgucc fusionar --nombre dataset-v1 --forzar  # rehacer la fusión

./lab test          # pruebas puras en el host
./lab test-docker   # las mismas en Python 3.10 (mininet) y 3.8 (controller)
# integración (con ./lab up):
docker compose exec mininet python3 -m unittest tests.integracion.test_lanzador -v
docker compose exec mininet python3 -m unittest tests.integracion.test_captura -v
docker compose exec mininet python3 -m unittest tests.integracion.test_validacion -v   # ~2 min
```

```bash
# Parte 2 (entrenamiento; no necesita la red levantada)
./lab jupyter                     # JupyterLab con sklearn 0.24 (imprime la URL con token)
./lab trainer pgucc pliegues      # pliegues por sesión de cada vista
./lab trainer pgucc entrenar --rapido   # 8 modelos + línea base por vista, sin ajuste
./lab trainer pgucc entrenar           # con ajuste anidado; elige el ganador de cada vista (~14 min)
./lab trainer pgucc autenticidad       # pruebas anti-fuga (~10 min)
./lab trainer pgucc robustez           # intervalos por bootstrap de sesiones + Wilcoxon (~4 min)
./lab trainer pgucc errores            # análisis de errores y detección por ataque (~30 s)
./lab trainer pgucc graficos           # PNG de resultados (también en notebooks/02_resultados)
./lab trainer pgucc finalizar          # reentrena y guarda el modelo elegido de cada vista
./lab verificar-controlador            # los modelos cargan y predicen igual en el controller
./lab trainer pgucc evaluar-final      # evaluación ÚNICA en el lote de prueba
./lab informe                          # informe HTML con todas las tablas y gráficos
./lab lstm pgucc lstm                  # experimento LSTM (contenedor aparte con PyTorch)

# Parte 3 (defensor en vivo; con ./lab up)
docker compose exec mininet pgucc escenario escenarios/demo_syn.yaml   # demo: ataque → bloqueo en ~4 s
./lab jupyter-down
```

FlowManager (GUI del controlador): http://127.0.0.1:8080

## Red

Spine-leaf: 2 spines (s11, s12), 3 leaves (s21–s23), 4 hosts por leaf
(h1–h12, 10.1.1.1–12). La describe `red/topologia_12.yaml`, generado con:

```bash
python3 -m pgucc topologia generar --spines 2 --leaves 3 --hosts-por-leaf 4 \
        --salida red/topologia_12.yaml
```

## Estado

| Incremento | Estado |
|---|---|
| 1.1 Red dockerizada + reenvío + pingall | ✅ |
| 1.2 Núcleo puro (plan, catálogo, etiquetas, ventanas, features) | ✅ |
| 1.3 Sesión en vivo + vigilante | ✅ |
| 1.4 Captura (tcpdump + colector Ryu) | ✅ |
| 1.5 Maestro + validación pcap + tasa real | ✅ |
| 1.6 Lotes + fusión | ✅ |
| 2.1 Contenedor trainer + carga de vistas + pliegues por sesión | ✅ |
| 2.2 Catálogo de 8 modelos + línea base + evaluación por sesión + umbral | ✅ |
| 2.3 Rejillas + validación anidada + regla del ganador (peor pliegue) | ✅ |
| 2.4 Autenticidad (anti-fuga) + robustez (bootstrap por sesión, Wilcoxon) | ✅ |
| 2.5 Análisis de errores + métricas por evento + gráficos (notebook 02) | ✅ |
| 2.6 Modelos finales (cargan en el controller) + evaluación única en prueba | ✅ |
| 2.7 LSTM (1.ª en D4 → elegida; exportada a numpy, corre en el controller) | ✅ |
| 3.1–3.4 Motor, umbrales con margen, defensor en vivo en Ryu, bloqueo real | ✅ |
| 3.5–3.6 Lotes nuevos (ataques más lentos) y ajuste de D4 (→ KNN) | ✅ |
| 3.7 Evaluación del defensor en vivo: 93 % bloqueados, 0 falsos bloqueos | ✅ |
| 3.8 Modo escenario: 3 demos en YAML (`pgucc escenario`) | ✅ |

## Cómo citar

Si usa este software, cítelo con los metadatos de [`CITATION.cff`](CITATION.cff)
(botón *Cite this repository* de GitHub). Cite la versión con DOI que
corresponda a los resultados que reproduce. La versión del artículo es la
1.0.2: [10.5281/zenodo.25341861](https://doi.org/10.5281/zenodo.25341861).

## Licencia

[MIT](LICENSE). `pgucc/ryu_apps/base_switch.py` y la lógica de reenvío de
`pgucc/ryu_apps/reenvio.py` se basan en código de Maen Artimy, también bajo
licencia MIT; su aviso de copyright se conserva en el archivo.
