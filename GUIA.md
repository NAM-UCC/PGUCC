# Guía de uso de PGUCC

Esta guía explica, paso a paso, cómo funciona el proyecto y para qué sirve cada
comando. Sirve para ponerlo a prueba de punta a punta cuando esté terminado.
Se actualiza con cada parte: todo comando nuevo entra aquí con su explicación.

> Todos los comandos se escriben desde la carpeta del proyecto:
> `cd ~/Desktop/PGUCC`

---

## 0. Qué hace el proyecto, en una página

```
 Parte 1: datos                    Parte 2: modelos              Parte 3: defensa
 ───────────────                   ────────────────              ────────────────
 red SDN en Docker                 (por construir)               (por construir)
   │
   ▼
 sesiones de 5 min con tráfico normal + ataques DDoS
   │   (el generador sabe qué hace cada host → etiqueta exacta)
   ▼
 se graba: contadores OpenFlow cada 2 s + pcap en cada borde
   │
   ▼
 maestro.csv por sesión (ventanas de 2 s × 12 puertos) + validación con el pcap
   │
   ▼
 dataset: maestro + vistas D1–D4  ──────────────►  entrenar y elegir modelo ──► bloquear en vivo
```

- **La red:** un controlador Ryu y una red Mininet spine-leaf (2 spines,
  3 leaves, 12 hosts `h1`–`h12`, IPs `10.1.1.1`–`10.1.1.12`). Corren en dos
  contenedores Docker: `controller` y `mininet`.
- **La etiqueta no se adivina.** La escribe el generador, que sabe qué proceso
  lanzó en cada host y cuándo. El pcap solo sirve para **rechazar** sesiones
  dudosas y nunca para corregir etiquetas.
- **Dos lotes con semillas distintas:** `entrenamiento` (28 sesiones) para
  entrenar y elegir el modelo, y `prueba` (10 sesiones) que se reserva para la
  evaluación final.
- **Cuatro vistas** del dataset, una por familia de ataque:

| Vista | Ataques positivos |
|---|---|
| D1 `tcp_flood` | syn_flood, ack_flood, synack_flood |
| D2 `volumetrico` | udp_flood, icmp_flood |
| D3 `spoofing` | syn_flood_spoofed |
| D4 `baja_tasa` | syn_low_rate |

Más detalle: arquitectura en [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md),
formato de cada archivo en [`docs/CONTRATO_DATOS.md`](docs/CONTRATO_DATOS.md) y
decisiones de la Parte 1 en [`docs/PLAN_PARTE1.md`](docs/PLAN_PARTE1.md).

---

## 1. Requisitos

- Docker con Compose v2. Se comprueba con `docker compose version`.
- Python 3 en el anfitrión, solo para las pruebas rápidas (`./lab test`) y
  para crear el token de Jupyter.
- Una VM estable: **4 vCPU** (con 6 se congelaba) y unos **4 GB libres en
  disco** para una corrida grande.
- No hace falta `make` ni `sudo`: los atajos están en el script `./lab`.

---

## 2. Levantar y verificar la red

```bash
./lab up
```
Construye las imágenes la primera vez y levanta `controller` y `mininet`.
Espera a que el controlador escuche OpenFlow (puerto 6633). Las siguientes
veces arranca en segundos.

```bash
./lab pingall
```
Crea la red, hace ping de todos contra todos y la apaga. **Debe decir
`0.0 % de pérdida`** (132/132). Si no, la red no está lista y no tiene sentido
generar datos.

```bash
./lab logs
```
Muestra en vivo el log del controlador Ryu (Ctrl+C para salir). Al conectar
cada switch aparece un `ErrorMsg` con código 1,5: es conocido e inofensivo.

```bash
./lab shell        # abre bash dentro del contenedor mininet
pgucc red          # (ya dentro) levanta la red y abre la CLI de Mininet
```
Sirve para explorar a mano, por ejemplo con `h1 ping h5` o `nodes`. Con
`exit` se sale de Mininet y otra vez `exit` sale del contenedor.

FlowManager, la interfaz web del controlador: <http://127.0.0.1:8080>

```bash
./lab down
```
Apaga los contenedores. **No borra datos**: todo lo grabado queda en `datos/`.

---

## 3. Pruebas automáticas

```bash
./lab test           # pruebas unitarias en el anfitrión (segundos)
./lab test-docker    # las mismas en Python 3.10 (mininet) y 3.8 (controller)
```
Prueban la lógica pura: plan, etiquetas, ventanas, features, validación y
fusión. Todas deben salir `OK`.

Pruebas de integración, que necesitan la red levantada con `./lab up`:
```bash
docker compose exec mininet python3 -m unittest tests.integracion.test_lanzador -v
docker compose exec mininet python3 -m unittest tests.integracion.test_captura -v
docker compose exec mininet python3 -m unittest tests.integracion.test_validacion -v   # ~2 min
```
- `test_lanzador`: lanza y mata procesos en los hosts y detecta cuando uno muere.
- `test_captura`: graba una sesión corta y revisa port stats y pcap.
- `test_validacion`: graba una sesión buena (debe salir `ok`) y una saboteada
  (debe salir `rechazada`).

---

## 4. Ver qué se va a generar (sin red)

```bash
docker compose run --rm --no-deps mininet pgucc planear
docker compose run --rm --no-deps mininet pgucc planear --lote prueba
docker compose run --rm --no-deps mininet pgucc planear --guardar datos/planes
```
Lee `config/experimento.yaml` y muestra el plan de cada sesión: qué ataques
hay, en qué segundos y si hay flash crowd. También muestra cuántas sesiones
tiene cada tipo de ataque (la cobertura). Al final comprueba que **ningún plan
se repite entre lotes**, con la línea `huellas compartidas entre lotes: 0`.
Con la misma semilla el plan sale siempre igual (reproducible). `--guardar`
escribe cada plan como JSON.

Para cambiar el experimento (duración, número de sesiones, tasas, semillas) se
edita `config/experimento.yaml`. Si se cambia, el `experimento_sha256` cambia y
las sesiones viejas ya no cuentan como hechas.

---

## 5. Probar una sola sesión

```bash
docker compose exec mininet pgucc sesion --lote prueba --idx 1
```
Corre la sesión número 1 del lote `prueba` completa (300 s) con captura. Al
terminar construye su `maestro.csv` y la valida. Sale con código 0 si quedó `ok`.

Variantes para probar rápido:
```bash
docker compose exec mininet pgucc sesion --lote prueba --idx 1 --recortar 60      # solo 60 s
docker compose exec mininet pgucc sesion --lote prueba --idx 1 --sin-captura      # sin pcap ni port stats
```
Las sesiones recortadas quedan marcadas y **la fusión las rechaza**, así que no
contaminan el dataset.

Revisar o reprocesar una sesión ya grabada:
```bash
docker compose exec mininet pgucc revisar-captura datos/lotes/prueba/sesiones/<id>
docker compose exec mininet pgucc procesar       datos/lotes/prueba/sesiones/<id>
```
- `revisar-captura`: dice si llegaron los port stats cada 2 s en los 12 puertos
  y si tcpdump descartó paquetes.
- `procesar`: vuelve a construir `maestro.csv` y `validacion.json`. Imprime, por
  cada ataque, la tasa nominal y la real medida en el pcap (`pps_real`).

**Cómo leer la salida de una sesión:**
```
entrenamiento-004-...: completa (lag máx 0.082 s)          ← la VM no se congeló (límite 3 s)
captura: ok | port_stats ok (1824 líneas, 12 puertos) | pcap ok (descartes del kernel: 0)
maestro: 1800 filas (150 ventanas x 12 puertos), 189 con ataque, ...
validación: OK
   e5  h2  syn_flood  59.2 s  nominal 1264.0 pps  real 953.4 pps (0.754x)  cobertura 1.0
```
hping3 entrega menos de lo que se le pide: alrededor de 0,7× a 1000 pps y
0,52× a 3000 pps. Por eso se reporta la tasa real.

---

## 6. Generar el dataset completo

```bash
docker compose exec mininet pgucc generar --fusionar dataset-v1
```
Este es **el comando de la Parte 1**. Hace todo solo:

1. Calcula los planes de los dos lotes y verifica que no compartan huellas.
2. Corre cada sesión en vivo: 28 de entrenamiento y luego 10 de prueba, de
   5 min cada una.
3. Al terminar cada sesión construye su maestro y la valida contra el pcap.
4. Si una sesión sale mal la repite una vez (`--reintentos 1`). Si quedan menos
   de 2 GB libres en disco, se detiene.
5. Al final fusiona las sesiones válidas en `datos/datasets/dataset-v1/`.

Dura **unas 2 h 45 min** (la corrida del 2026-11-17 tardó 166 min). Para no
depender de la terminal, se puede dejar en segundo plano guardando el log:
```bash
nohup docker compose exec -T mininet pgucc generar --fusionar dataset-v1 \
      > datos/generar-v1.log 2>&1 &
tail -f datos/generar-v1.log          # ver el avance (Ctrl+C solo deja de mirar)
```

**Es reanudable.** Si se corta (por apagar la VM, por ejemplo), basta con
lanzar el mismo comando otra vez: salta los planes que ya tienen una sesión
`ok` (`... ya está hecho, se salta`) y sigue con los que faltan.

Corrida corta, para probar que todo funciona (unos 26 min):
```bash
docker compose exec mininet pgucc generar --limite entrenamiento=4 --limite prueba=2 --fusionar corta
```

Otros comandos del generador:
```bash
docker compose exec mininet pgucc lotes                                   # cuántos planes van hechos por lote
docker compose exec mininet pgucc fusionar --nombre dataset-v1 --forzar   # rehacer solo la fusión
```

**Para regenerar desde cero** hay que mover o borrar `datos/lotes/`, porque si
no el generador da por hechas las sesiones existentes:
```bash
mv datos/lotes datos/lotes-viejo      # o borrarla si ya no se necesita
```

---

## 7. Qué queda en disco

```
datos/
  lotes/<lote>/lote.json                  estado del lote (qué planes están hechos)
  lotes/<lote>/sesiones/<id>/
     plan.json        lo que se pensaba hacer
     etiquetas.jsonl  lo que pasó de verdad (la fuente de las etiquetas)
     sesion.json      metadatos: estado, lag de la VM, hosts
     port_stats.jsonl contadores OpenFlow cada 2 s (la fuente de las features)
     pcap/            una captura por puerto de borde (solo para validar)
     captura.json     estado de la grabación
     maestro.csv      una fila por (ventana de 2 s, puerto)
     validacion.json  ok | rechazada, con motivos y pps_real por ataque
  datasets/<nombre>/
     maestro.csv                  todas las filas útiles, con columna `lote`
     D1_tcp_flood.csv … D4_baja_tasa.csv   las cuatro vistas (columna `label`)
     resumen.json                 sesiones aceptadas/rechazadas y conteos por vista y lote
```

Tamaños de `dataset-v1`: lotes 3,1 GB (casi todo pcap) y dataset 44 MB.
`datos/` no entra en git.

Ver el resumen del dataset:
```bash
python3 -m json.tool datos/datasets/dataset-v1/resumen.json | less
head -3 datos/datasets/dataset-v1/D1_tcp_flood.csv
```

Columnas de las vistas: `lote, session_id, host, dpid, port, win_inicio,
win_fin, t_rel`, las 7 features (`rx_pps, tx_pps, rx_Bps, tx_Bps,
rx_bytes_por_pkt, tx_bytes_por_pkt, ratio_tx_rx_pkts`), `label` y la verdad
(`label_ataque, label_victim, role, attack_type, traffic_type, transition`).

---

## 8. Problemas conocidos

> **Una sola red a la vez.** `pingall`, `pgucc sesion`, `pgucc generar` y
> `pgucc red` levantan Mininet con los mismos nombres de switches. Nunca
> corras dos al mismo tiempo. Para ver si hay algo corriendo:
> `docker compose exec mininet pgrep -af pgucc`.

| Síntoma | Causa y solución |
|---|---|
| Sesiones `anomala`, lag de decenas de segundos, `RCU stall` en `journalctl -k` | La VM se congela. Con 4 vCPU (no 6) y sin la "tortuga" de Hyper-V en VirtualBox quedó estable |
| `pingall` con pérdida | El controlador no terminó de arrancar: `./lab down && ./lab up` |
| `*** Error setting resource limits` | Aviso de Mininet dentro de Docker, inofensivo |
| `ErrorMsg ... 1,5` en el log del controlador | Inofensivo (EPERM al conectar los switches) |
| El generador se detiene por disco | Quedan menos de 2 GB: liberar espacio y relanzar, porque es reanudable |
| Una grabación quedó colgada o se lanzó algo encima | `docker compose exec mininet sh -c 'pkill -INT -f "pgucc generar"'`; si no termina, `pkill -KILL`, y después `mn -c`. Borrar la sesión a medio grabar y relanzar (es reanudable) |
| `datos/generar-v1.log` es de root | Se escribió desde el contenedor. Para borrarlo: `docker compose exec mininet rm /opt/pgucc/datos/generar-v1.log` |

---

## 9. Recorrido completo de prueba (Parte 1)

1. `./lab up` y luego `./lab pingall`, que debe dar 0 % de pérdida.
2. `./lab test` y `./lab test-docker`, que deben salir `OK`.
3. `docker compose run --rm --no-deps mininet pgucc planear`, que debe mostrar
   0 huellas compartidas.
4. `docker compose exec mininet pgucc sesion --lote prueba --idx 1 --recortar 60`,
   que debe terminar con `validación: OK`.
5. `docker compose exec mininet pgucc generar --limite entrenamiento=4 --limite prueba=2 --fusionar corta`,
   que debe producir `datos/datasets/corta/` con D1–D4.
6. (Opcional, unas 3 h) `pgucc generar --fusionar dataset-v1` para la corrida completa.
7. `./lab down`.

---

## 10. Parte 2: entrenamiento de modelos

Plan completo y decisiones en [`docs/PLAN_PARTE2.md`](docs/PLAN_PARTE2.md).
En resumen: un modelo binario por vista (D1–D4), elegido entre 8 candidatos
con validación **por sesión**, y probado contra trampas antes de evaluarlo una
sola vez en el lote de prueba.

### 10.1 El contenedor de entrenamiento (`trainer`)

El entrenamiento corre en un contenedor aparte, `trainer`, con **Python 3.8 y
scikit-learn 0.24**: las mismas versiones que tendrá el controlador. Así, el
modelo que se guarde aquí carga sin conversiones en el defensor (Parte 3).
Las versiones están fijadas en `docker/requirements-ml.txt`.

`trainer` no arranca con `./lab up` (pertenece al perfil `train`) y **no
necesita la red levantada**: solo lee `datos/datasets/`.

```bash
./lab jupyter
```
Construye la imagen la primera vez (unos minutos) y levanta JupyterLab. Imprime
la dirección con el token, por ejemplo `http://127.0.0.1:8888/lab?token=…`.
Abre esa dirección en el navegador de la VM. El token se crea solo la primera
vez y se guarda en `.env`, que no entra en git. Sin token, JupyterLab rechaza
la conexión.

```bash
./lab jupyter-down
```
Apaga JupyterLab. Los notebooks guardados quedan en `notebooks/`.

```bash
./lab trainer <comando>
```
Corre un comando suelto dentro del contenedor de entrenamiento, sin abrir
Jupyter. Por ejemplo:
```bash
./lab trainer pgucc pliegues
./lab trainer python3 -c "import sklearn; print(sklearn.__version__)"   # 0.24.0
```

`./lab test-docker` ahora también corre las pruebas dentro de `trainer`. Ahí se
ejecutan además las pruebas que necesitan pandas: en el anfitrión salen como
`skipped`.

### 10.2 Configuración: `config/modelado.yaml`

Fija el protocolo de evaluación: el dataset (`dataset-v1`), qué lote es de
entrenamiento y cuál de prueba, la semilla, el número de pliegues externos (5)
e internos (3) y el tope de falsas alarmas (1 %). Está separado de
`config/experimento.yaml` a propósito: si cambiara ese archivo, las sesiones ya
grabadas dejarían de contar como hechas.

### 10.3 Pliegues por sesión

```bash
./lab trainer pgucc pliegues                      # las 4 vistas
./lab trainer pgucc pliegues --vista D3 --internos   # D3, con los pliegues internos
./lab trainer pgucc pliegues --vista D1 --detalle    # qué sesiones caen en cada pliegue
```
Muestra cómo se reparten las 28 sesiones de entrenamiento de cada vista en los
5 pliegues que se usarán para comparar modelos. Garantiza tres cosas:

1. **Una sesión entera cae en un solo pliegue.** Si filas de la misma sesión
   quedaran a los dos lados, el modelo "reconocería" la sesión y los resultados
   saldrían inflados.
2. **Cada pliegue tiene sesiones con ataque, repartidas parejo.** Por ejemplo,
   en D3 las 9 sesiones con ataque quedan 1-2-2-2-2. Así ningún pliegue queda
   sin nada que detectar.
3. **Es reproducible.** La misma semilla da los mismos pliegues en cualquier
   máquina y versión de Python.

Con `--internos` también muestra los pliegues internos de cada pliegue externo.
Se usan para ajustar los hiperparámetros solo con sesiones de entrenamiento, sin
mirar nunca la sesión con la que se evalúa (validación anidada).

### 10.4 Notebook de exploración

`notebooks/01_datos_y_pliegues.ipynb` (abrir con `./lab jupyter`) muestra:
- tamaño y desbalance de cada vista (D1 2,9 % de positivos … D3 1,3 %);
- cuántos positivos aporta cada sesión;
- la mediana de las 7 features en ventanas normales y de ataque;
- la tabla de pliegues.

No tiene lógica propia: llama a `pgucc`. También se puede ejecutar sin abrir el
navegador:
```bash
./lab trainer jupyter nbconvert --to notebook --execute --output /tmp/salida.ipynb \
      notebooks/01_datos_y_pliegues.ipynb
```

### 10.5 Primera comparación de modelos (modo rápido, sin ajuste)

```bash
./lab trainer pgucc entrenar --rapido                         # 4 vistas × 9 modelos (~2 min)
./lab trainer pgucc entrenar --rapido --vista D3              # una vista
./lab trainer pgucc entrenar --rapido --vista D1 --modelo RF --modelo LR   # algunos modelos
```
Compara los modelos **con sus parámetros por defecto** (el ajuste llega en 2.3)
usando los 5 pliegues por sesión. En cada pliegue entrena con 4/5 de las
sesiones y puntúa la quinta parte restante. Al final, cada ventana tiene un
puntaje de un modelo que **nunca vio su sesión**, y de ahí salen las métricas.

**Los modelos** (sigla → modelo):

| Sigla | Modelo | Cómo compensa el desbalance |
|---|---|---|
| BASE | Línea base: una sola feature como puntaje (elige la mejor) | — |
| LR | Regresión logística | pesos de clase |
| DT | Árbol de decisión | pesos de clase |
| RF | Random Forest (200 árboles) | pesos de clase |
| HGB | Gradient Boosting (HistGB) | pesos por fila |
| GNB | Gaussian Naive Bayes | pesos por fila |
| SVC | Máquina de soporte, kernel RBF | pesos de clase |
| KNN | K vecinos (k = 15) | no admite pesos |
| MLP | Red neuronal (32 y 16 neuronas) | no admite pesos |

LR, SVC, KNN y MLP reciben las features con `log1p` y estandarizadas, porque
las tasas van de 0 a decenas de miles. Ese paso se ajusta solo con las sesiones
de entrenamiento de cada pliegue. La línea base va siempre: si un modelo no le
gana, no aporta nada.

**Cómo leer la tabla:**

| Columna | Significa |
|---|---|
| PR-AUC | Calidad del modelo sin importar el umbral: 1 = perfecto, y al azar ≈ % de positivos (1–3 %). **Con esta se elige** |
| PR-AUC pliegues (mín–máx) | Si varía mucho entre pliegues, el modelo depende de qué sesiones le tocaron |
| recall | % de ventanas de ataque detectadas con el umbral de operación |
| precisión | De las alarmas, % que eran ataque de verdad |
| FPR | % de ventanas normales marcadas como ataque (tope: 1 %) |
| FP víctima | Falsas alarmas sobre la víctima: en la Parte 3 serían bloquear a quien se defiende |
| entrenar s / pred ms/1000 | Costo de entrenar y de predecir 1000 ventanas (importa para el controlador) |

**El umbral de operación:** entre los umbrales que dejan como máximo 1 % de
ventanas normales en alarma, se usa el que detecta más ataques y, a igualdad,
el más alto. Así no se gastan falsas alarmas que no hacen falta.

Resultados en `datos/modelos/dataset-v1/rapido/`: `<vista>.json` con las
métricas, versiones y protocolo, y `<vista>_oof.csv.gz` con el puntaje de cada
ventana por modelo, que se usará en el análisis de errores.

### 10.6 Ajuste de hiperparámetros y elección del ganador (modo anidado)

```bash
./lab trainer pgucc entrenar                       # 4 vistas × 9 modelos, con ajuste
./lab trainer pgucc entrenar --vista D1            # una vista
./lab trainer pgucc entrenar --vista D4 --modelo RF --modelo HGB
```
Sin `--rapido`, cada modelo prueba una **rejilla pequeña** de hiperparámetros
(de 3 a 6 combinaciones, en `pgucc/modelado/catalogo.py`, `REJILLAS`). Por
ejemplo, la profundidad del árbol, la C de la LR y del SVC, la k de KNN o las
capas del MLP.

**Validación anidada:** en cada uno de los 5 pliegues externos, la combinación
se elige con 3 pliegues *internos* armados solo con las sesiones de
entrenamiento de ese pliegue. La sesión con la que se evalúa **nunca** participa
en la elección. Si participara, los resultados saldrían optimistas, porque se
estaría eligiendo la combinación que mejor le va a esa sesión.

**Regla del ganador** (`pgucc/nucleo/seleccion.py`, decidida el 2026-11-17):
1. Se ordena por la PR-AUC del **peor pliegue**, para que un buen promedio no
   esconda un pliegue en el que el modelo falla del todo.
2. Si dos modelos quedan a menos de 0,02, gana el de **menos falsas alarmas
   sobre la víctima**.
3. Si siguen empatados, gana el **más liviano** (menos ms por 1000 ventanas).

La línea base compite como uno más. Si gana, se dice.

**Decisiones declaradas:** `config/decisiones_modelado.yaml` registra las
excepciones a la regla, con fecha, el modelo que elegía la regla y el motivo.
Hoy hay dos: en D1 se usa HGB en lugar de DT, por el análisis por evento
(10.11), y en D4 la LSTM en lugar de KNN, por el experimento LSTM (10.13). La evaluación final, los gráficos y `pgucc errores` usan el **modelo
elegido**. Si la regla deja de elegir lo que dice el archivo, el sistema avisa
con un error en lugar de aplicar la decisión a ciegas.

La salida, por vista, muestra la tabla ordenada por peor pliegue, la línea
`GANADOR D?: <modelo> (motivo)` y los hiperparámetros elegidos, tanto en cada
pliegue como los finales. Los finales son los que se usarán para reentrenar con
las 28 sesiones.

Resultados en `datos/modelos/dataset-v1/anidado/`: `<vista>.json`,
`<vista>_oof.csv.gz` y `seleccion.json`, con el ganador de cada vista, su
umbral y sus hiperparámetros.

### 10.7 Pruebas anti-fuga: ¿el modelo hace trampa?

```bash
./lab trainer pgucc autenticidad                    # 4 vistas, LR y RF (~10 min)
./lab trainer pgucc autenticidad --vista D3 --modelo LR -n 30
```
Dos pruebas por vista:

1. **Solo metadatos.** Se entrena con lo que *no* es tráfico: número de host,
   switch, puerto y momento de la sesión. Si así se detectaran ataques, habría
   una pista escondida y los resultados no valdrían. Debe salir cerca de la
   proporción de positivos y por debajo de la línea base: `-> sin fuga`.
2. **Etiquetas desplazadas.** En cada host de cada sesión se corre la serie de
   etiquetas en el tiempo y se repite toda la validación (`-n` veces). Las
   etiquetas ya no caen donde hubo ataque, así que el modelo debería caer al
   azar. El p-valor dice qué tan probable es lograr el resultado real por
   casualidad: con 30 corridas, el mínimo posible es 0,032 (1/31).

Sale con código 1 si alguna vista muestra fuga o no es significativa. Resultados
en `datos/modelos/dataset-v1/autenticidad/<vista>.json`.

No conviene pasar `--modelo SVC`: con etiquetas que no tienen sentido, el SVC
tarda mucho más (alrededor de 1 min por corrida).

### 10.9 Robustez estadística: ¿la diferencia es real o es ruido?

```bash
./lab trainer pgucc robustez              # 4 vistas, 2000 re-muestreos (~4 min)
./lab trainer pgucc robustez --vista D1 -n 500
```
Necesita haber corrido antes `pgucc entrenar`, porque usa sus puntajes fuera de
pliegue. Para cada modelo muestra:

- **PR-AUC [IC 95 %]:** se re-muestrean las 28 sesiones con reemplazo 2000
  veces (sesiones enteras, nunca filas sueltas) y se recalcula la PR-AUC. El
  intervalo dice cuánto podría variar la métrica con otras sesiones.
- **ganador − modelo [IC 95 %]:** la diferencia con el ganador, calculada sobre
  los mismos re-muestreos. Si el intervalo cruza el 0 (se marca con `≈`), con
  estos datos **no se puede decir cuál de los dos es mejor**.
- **Wilcoxon por sesión:** en cada sesión con ataques se compara la PR-AUC del
  ganador con la del modelo. `g/e/p` = sesiones en que el ganador gana, empata
  o pierde. `p` es el p-valor exacto bilateral (con 9 sesiones, el mínimo
  posible es 0,004).

La línea final enumera los modelos indistinguibles del ganador. Resultados en
`datos/modelos/dataset-v1/anidado/robustez/<vista>.json`.

### 10.11 Análisis de errores y detección por ataque

```bash
./lab trainer pgucc errores                     # ganador de cada vista (~30 s)
./lab trainer pgucc errores --vista D1 --modelo HGB   # otro modelo
```
Usa los puntajes del modo anidado con el umbral de operación de cada modelo.
Por vista, muestra:

- **Ataques detectados:** un *ataque* (evento) es una racha de ventanas de
  ataque del mismo host. Cuenta como detectado si alguna de sus ventanas queda
  en alarma. Es lo que importa para defender, más que el recall por ventana.
- **Latencia:** segundos desde la primera ventana completa de ataque hasta la
  primera alarma. Sale 0 s porque la ventana de transición no está en el
  dataset: la real es de hasta 2–4 s y se mide en vivo en la Parte 3.
- **Falsas alarmas por hora de puerto**, contadas como ventanas y como
  *episodios* (rachas seguidas). El defensor bloquearía una vez por episodio.
- **Por tipo de ataque y por tasa** del atacante: qué se escapa.
- **Falsas alarmas por rol** (víctima, legítimo, ocioso, atacante en reposo) y
  **por tipo de tráfico** (http, iperf, ping, flash crowd).
- **Ataques no detectados**, uno por uno.
- **Todos los modelos:** la misma métrica de eventos para comparar.

Resultados en `datos/modelos/dataset-v1/anidado/errores/<vista>.json`.

### 10.12 Modelos finales y evaluación en el lote de prueba

**1. Reentrenar y guardar** el modelo elegido de cada vista con las 28 sesiones:
```bash
./lab trainer pgucc finalizar
```
Por vista toma el modelo elegido (la regla o la decisión declarada) con sus
hiperparámetros finales. Recalcula el umbral con validación por sesión usando
**esos** hiperparámetros, lo entrena con todo el lote de entrenamiento y lo
guarda en `datos/modelos/dataset-v1/final/<vista>/`:
- `modelo.joblib`: el modelo de scikit-learn 0.24;
- `modelo.json`: modelo, hiperparámetros, **umbral**, las 7 features **en
  orden**, versiones, sha256 del CSV con que se entrenó y una muestra de
  control (40 filas con su puntaje esperado).

También guarda la línea base de cada vista (`<vista>_BASE/`), para comparar.

**2. Verificar que cargan y predicen igual:**
```bash
./lab trainer pgucc verificar-modelo     # en el trainer
./lab verificar-controlador              # en el controller (Python 3.8, Alpine)
```
Carga cada modelo y compara sus puntajes sobre la muestra de control con los
guardados. Debe decir `carga OK … IGUAL` en las 8 carpetas. `verificar-controlador`
lo hace en un contenedor desechable del controller, con scikit-learn 0.24.0
instalado desde Alpine. La imagen no se modifica: la instalación definitiva
llega en la Parte 3.

**3. Evaluación final, una sola vez:**
```bash
./lab trainer pgucc evaluar-final
```
Evalúa cada modelo final sobre el lote de **prueba**: 10 sesiones grabadas con
otra semilla que nunca se usaron para elegir. Muestra la PR-AUC con intervalo
por bootstrap de las sesiones de prueba, la línea base y la diferencia, recall,
precisión y FPR en el umbral (junto a lo que prometía la validación), ataques
detectados, falsas alarmas por hora y sobre la víctima, y los ataques no
detectados.

Se guarda en `final/<vista>_prueba.json`. **Si se vuelve a correr, se niega**:
la evaluación final se hace una vez. Para repetirla (por ejemplo, tras corregir
un error de código) hay que escribir el motivo, que queda registrado junto con
el resultado anterior:
```bash
./lab trainer pgucc evaluar-final --vista D1 --repetir "corregido el cálculo de X"
```

**4. Informe HTML** con todas las tablas y gráficos:
```bash
./lab informe          # → datos/modelos/dataset-v1/informe.html (se abre con el navegador)
```

### 10.13 Experimento LSTM

```bash
./lab lstm pgucc lstm                    # 4 vistas (~2 min); la imagen pesa ~1,7 GB la primera vez
./lab lstm pgucc lstm --vista D4 --ventanas 8 --epocas 12
```
Una red LSTM (PyTorch, CPU) que ve las **últimas N ventanas** de cada puerto
(por defecto 8, es decir 16 s), no solo la actual. Corre en su propio
contenedor `lstm` (Python 3.10) para no tocar las versiones del trainer, que
deben coincidir con las del controller.

Usa los **mismos pliegues por sesión, el mismo umbral y las mismas métricas**
que los demás modelos. Al final pone a la LSTM en la tabla de su vista con la
regla del ganador e indica su puesto. Configuración fija (32 neuronas, 12
épocas), sin ajuste de hiperparámetros. Resultados en
`datos/modelos/dataset-v1/lstm/`.

**`--finalizar`** entrena la LSTM con todo el lote de entrenamiento y la
exporta a `final/<vista>/` (`pesos.npz` + `modelo.json`). Solo lo hace en las
vistas cuyo modelo elegido es la LSTM (hoy D4, por decisión declarada); en las
demás no toca nada. La exportada se ejecuta **solo con numpy**
(`pgucc/lstm/numpy_red.py`), así que corre en el controller sin PyTorch.
`pgucc verificar-modelo` y `./lab verificar-controlador` la verifican igual
que a las demás.

```bash
./lab lstm pgucc lstm --finalizar
./lab verificar-controlador
```

`pgucc lstm` también agrega la LSTM a los resultados del modo anidado, para que
`robustez`, `errores` y los gráficos la incluyan. **Orden de los comandos**:
`entrenar` → `lstm` → `robustez` → `errores` → `graficos`. Si se vuelve a
correr `entrenar`, hay que volver a correr `lstm`.

Si una ventana anterior falta (las de transición no están en el dataset), esa
posición va en ceros y una columna `presente` lo indica. Se comprobó que esa
columna sola no delata los ataques: da PR-AUC igual al azar.

### 10.10 Gráficos de resultados

**En Jupyter:** `./lab jupyter`, abrir `notebooks/02_resultados.ipynb` y
*Run → Run All Cells*. Solo lee los resultados de `entrenar`, `autenticidad`
y `robustez`, así que tarda segundos. Muestra la tabla de modelos elegidos y nueve
gráficos, cada uno con su explicación:

1. **Comparación de modelos**: PR-AUC global y del peor pliegue por modelo.
2. **Curvas precisión-recall** del ganador frente a la línea base, con el punto
   de operación.
3. **Intervalos del bootstrap**: `≈` marca a los modelos indistinguibles del
   ganador.
4. **Pruebas anti-fuga**: modelos reales frente a sus controles (metadatos,
   etiquetas desplazadas y línea base).
5. **Falsas alarmas sobre la víctima** por modelo.
6. **Extrapolación en D3**: por qué los árboles fallan con la sesión más lenta.
7. **Detección por ataque** de cada modelo, con los episodios de falsa alarma
   por hora (requiere `pgucc errores`).
8. **Errores de los ganadores**: detección por tipo de ataque y sobre quién
   caen las falsas alarmas.
9. **Validación contra prueba**: lo que prometía la validación frente a lo que
   dio el lote de prueba (requiere `pgucc evaluar-final`).

Colores: azul = ganador, naranja = línea base, gris = otros modelos.

**Como imágenes (PNG) para publicación:**
```bash
./lab trainer pgucc graficos
```
Guarda los mismos gráficos en PNG (150 ppp) en
`datos/modelos/dataset-v1/graficos/`, con nombres `01_comparacion_modelos.png`
… `08_errores_ganadores.png`. El 7 y el 8 aparecen después de correr
`pgucc errores`.

### 10.8 Experimentos con menos features

```bash
./lab trainer pgucc entrenar --rapido --features rx_bytes_por_pkt,tx_bytes_por_pkt,ratio_tx_rx_pkts \
      --nombre proporciones
```
Repite la comparación con un subconjunto de las 7 features. Sirve para probar
hipótesis sin tocar el dataset. Se guarda aparte, en
`datos/modelos/dataset-v1/rapido-<nombre>/`. El experimento de proporciones
del 2026-11-17 no mejoró en general (detalle en `docs/PLAN_PARTE2.md`, §4.1).

### Recorrido de prueba de la Parte 2 (se amplía con cada incremento)

1. `./lab test-docker`: tres suites en `OK`, la del trainer sin `skipped`.
2. `./lab trainer pgucc pliegues`: cada pliegue de cada vista con al menos una
   sesión con positivos.
3. `./lab jupyter`, abrir la dirección y ejecutar `01_datos_y_pliegues` (menú
   *Run → Run All Cells*). Después, `./lab jupyter-down`.
4. `./lab trainer pgucc entrenar --rapido`: tabla por vista; ningún modelo
   debería perder contra BASE por mucho y los resultados quedan en
   `datos/modelos/dataset-v1/rapido/`.
5. `./lab trainer pgucc autenticidad`: `sin fuga` y `todos significativos` en
   las 4 vistas (código de salida 0).
6. `./lab trainer pgucc entrenar`: una línea `GANADOR` por vista y
   `datos/modelos/dataset-v1/anidado/seleccion.json` con las 4 vistas.
7. `./lab trainer pgucc robustez`: en cada vista, la fila `BASE` sin `≈`. El
   ganador le gana a la línea base con un intervalo que no cruza el 0.
8. `./lab trainer pgucc errores`: por vista, ataques detectados, falsas
   alarmas por hora y por rol. Ninguna falsa alarma sobre tráfico legítimo.
9. `./lab trainer pgucc finalizar` y luego `./lab verificar-controlador`: las 8
   carpetas dicen `IGUAL`.
10. `./lab trainer pgucc evaluar-final`: si ya se corrió, se niega a repetir
    (eso también es la prueba). Los resultados están en `final/<vista>_prueba.json`.
11. `./lab trainer pgucc graficos` (nueve PNG) y `./lab informe` (HTML).
    En Jupyter, `02_resultados` se ejecuta completo sin errores.
12. `./lab lstm pgucc lstm`: por vista, la tabla con la LSTM y su puesto.

---

## 11. Parte 3: el defensor en vivo

Plan completo y decisiones en [`docs/PLAN_PARTE3.md`](docs/PLAN_PARTE3.md). El
defensor es una app Ryu que cada 2 s calcula las mismas 7 features, consulta
los 4 modelos y, si una alarma se confirma, bloquea al atacante con una regla
DROP en su leaf.

### 11.1 Configuración: `config/defensa.yaml`

Por vista: qué modelo usa (carpeta en `datos/modelos/dataset-v1/final/`), qué
umbral (`margen` o `modelo`), cuántas ventanas seguidas en alarma hacen falta
para bloquear (`confirmar`: 2, y 4 en D4), qué protocolos se cortan en el puerto
del atacante y por cuánto tiempo. También la prioridad entre vistas
(D3 → D2 → D1 → D4) y el modo (`bloquear` u `observar`).

**Cómo decide** (`pgucc/nucleo/motor.py`):
1. Bloquea cuando una vista alarma `confirmar` ventanas seguidas sobre el mismo
   host. Una ventana sin alarma reinicia la cuenta.
2. Corta solo los protocolos de esa familia: D1 tcp, D2 udp + icmp, D3 todo IP
   (las IP de origen son falsas) y D4 tcp. El host conserva lo demás.
3. El bloqueo es temporal: 30 s (60 s en D3 y D4). Si al vencer el host sigue
   atacando, se repite con el doble de tiempo, hasta 480 s.
4. Los **servidores protegidos** nunca se bloquean: generan un aviso
   `protegido`. Así se evita bloquear a la víctima, que en los floods TCP se
   parece al atacante.
5. En modo `observar` decide igual pero no corta nada.

### 11.2 Umbrales con margen

```bash
./lab trainer pgucc umbrales-defensa --extra D4_KNN
```
Para cada modelo del defensor, toma sus puntajes fuera de pliegue del
**entrenamiento** y pone el umbral en el **punto medio del hueco** entre la
ventana normal más alta y el ataque más débil. En el entrenamiento da la misma
matriz de confusión que antes, pero deja margen para ataques más suaves que los
vistos (la causa del recall 0,53 de D3 en la Parte 2; bitácora, error 12). Por
ejemplo, en D3 el umbral pasa de 0,888 a 0,777. Se guarda en
`datos/modelos/dataset-v1/defensa/umbrales.json`.

`--extra D4_KNN` calcula también el del candidato KNN de D4, que compite con la
LSTM en el lote de ajuste (3.6). Ese candidato se crea con:
```bash
./lab trainer pgucc finalizar --vista D4 --modelo KNN --destino D4_KNN
```

### 11.3 Modo observar sin VM: reproducir sesiones grabadas

```bash
./lab trainer pgucc reproducir --lote entrenamiento --nombre humo-entrenamiento
./lab trainer pgucc reproducir datos/lotes/<lote>/sesiones/<id> --nombre una
./lab trainer pgucc reproducir --lote ajuste --d4 D4_KNN --nombre ajuste-knn   # (3.6)
```
Toma los **contadores crudos** grabados (`port_stats.jsonl`) y los pasa por el
**mismo camino que el defensor en vivo**: contadores → ventanas de 2 s → las 7
features → los 4 detectores → el motor de decisiones (en modo observar). No
hace falta levantar la red.

Después compara las decisiones con lo que pasó de verdad (`etiquetas.jsonl`).
Por sesión muestra ataques, detectados, bloqueados, falsos bloqueos y avisos
sobre servidores protegidos. Por vista, los **tiempos reales** de detección y
de bloqueo, medidos desde el inicio real del ataque (incluyen la ventana de
transición que la Parte 2 no veía).

- `--lote L`: todas las sesiones válidas de ese lote.
- `--d4 CARPETA`: usar otro modelo en D4 (por ejemplo `D4_KNN`).
- Resultados en `datos/modelos/dataset-v1/defensa/reproduccion/<nombre>/`: un
  JSON por sesión (eventos y evaluación) y `resumen.json`.

Los servidores protegidos de cada sesión salen de su `plan.json`.

### 11.4 El defensor en vivo (modo observar)

El controlador corre ahora tres apps:
`ryu-manager pgucc.ryu_apps.reenvio pgucc.ryu_apps.colector pgucc.ryu_apps.defensor`.
La imagen del controller trae scikit-learn 0.24 (las mismas versiones del
entrenamiento). Para reconstruirla después de cambiar el Dockerfile: `./lab up`.

- El **colector** publica cada respuesta de port stats como un evento interno
  con las mismas líneas que graba.
- El **defensor** escucha esos eventos. Carga los modelos **una vez, al
  arrancar** (lo dice el log: `./lab logs`, línea "Defensor: listo; modelos …").
- Solo actúa en las sesiones que lo piden.

```bash
docker compose exec mininet pgucc sesion --lote entrenamiento --idx 5 --recortar 200 \
       --defensa observar --guardar-en pruebas-defensa
```
- `--defensa observar|bloquear`: activa el defensor en esa sesión. La señal le
  pasa el modo y los **servidores protegidos** del plan.
- `--guardar-en LOTE`: guarda la sesión en `datos/lotes/LOTE/` para no mezclarla
  con los lotes de la Parte 1. Las sesiones con defensa llevan `origen: defensa`
  y la fusión las rechaza.

En la carpeta de la sesión queda `decisiones.jsonl` con una línea por ventana
(puntajes y alarmas), cada evento (alerta, bloqueo, protegido) y el costo de
cada ciclo en ms. En el log del controlador aparecen los bloqueos
("BLOQUEO h1 D2 … solo observado").

**¿Decidió lo mismo que la reproducción?**
```bash
./lab trainer pgucc reproducir datos/lotes/pruebas-defensa/sesiones/<id> --nombre vivo --comparar
```
Debe decir `0 solo en vivo, 0 solo en reproducción` y una diferencia de puntaje
de ~1e-16. Además informa los ms por ciclo, que deben ser mucho menores que
2000.

### 11.5 Bloqueo real

Con `--defensa bloquear`, cuando el motor confirma un ataque el defensor instala
en el leaf **propio** donde está el atacante (modelo de amenaza:
`docs/PLAN_PARTE3.md` §0.1) una regla por protocolo:

```
prioridad 1000 · in_port = puerto del atacante · tcp|udp|icmp (o todo IP) → drop · hard_timeout
```

Para verla mientras corre una sesión:
```bash
docker compose exec mininet ovs-ofctl -O OpenFlow13 dump-flows s23 | grep priority=1000
```
`n_packets` muestra cuántos paquetes del ataque se están descartando. La regla
vence sola. Cuando vence, el switch avisa cuántos paquetes descartó y eso queda
en `decisiones.jsonl` (`"tipo": "regla"`). Al cerrar la sesión, y cuando un
switch se conecta, se borran las reglas del defensor que hayan quedado. Al
terminar, el `grep` anterior no debe mostrar nada.

**¿Cuánto ataque llegó a la víctima?**
```bash
docker compose exec mininet pgucc mitigacion /opt/pgucc/datos/lotes/pruebas-defensa/sesiones/<id>
```
Por ataque cuenta, con la firma de la Parte 1:
- en el pcap del **atacante**, los paquetes que **envió**;
- en el pcap de la **víctima**, los que le **llegaron** desde la MAC del atacante.

Los separa en antes y después del bloqueo. También lista las reglas vencidas y
los paquetes que descartó cada una. Se guarda en la sesión como
`mitigacion.json`.

### 11.6 Experimento del defensor: lotes nuevos

`config/experimento_defensa.yaml` usa el mismo generador que la Parte 1, con
**semillas nuevas** y **ataques más lentos** (floods desde 100 pps y SYN lento
desde 5 pps), que fueron el punto débil de la Parte 2. Va en un archivo aparte
para no cambiar el experimento de la Parte 1. Tiene dos lotes, y cada uno
declara cómo actúa el defensor:

| Lote | Sesiones | Defensor | Para qué |
|---|---|---|---|
| `ajuste` | 6 | observa | Elegir entre KNN y LSTM en D4 (3.6) |
| `evaluacion` | 10 | bloquea | La medición final, una sola vez (3.7) |

```bash
docker compose run --rm --no-deps mininet pgucc planear --config config/experimento_defensa.yaml \
       --contra config/experimento.yaml          # ver los planes; 0 huellas compartidas con la Parte 1
docker compose exec mininet pgucc generar --config config/experimento_defensa.yaml --lote ajuste       # ~31 min
docker compose exec mininet pgucc generar --config config/experimento_defensa.yaml --lote evaluacion   # ~52 min
docker compose exec mininet pgucc lotes --config config/experimento_defensa.yaml
```
`generar` pasa la defensa del lote a cada sesión (con sus servidores
protegidos) y es reanudable igual que en la Parte 1. Estas sesiones llevan
`origen: defensa` y nunca entran a un dataset de entrenamiento.

### 11.7 Ajuste: KNN contra LSTM en D4

```bash
./lab trainer pgucc reproducir --lote ajuste --nombre ajuste-lstm --comparar
./lab trainer pgucc reproducir --lote ajuste --d4 D4_KNN --nombre ajuste-knn
```
Se reproduce el lote de ajuste con cada candidato en D4 (las otras vistas no
cambian). La regla, fijada antes de ver estos datos y escrita como código
(`nucleo/seleccion.elegir_d4`), dice: gana el de **menos bloqueos sobre hosts
legítimos** siempre que bloquee **al menos tantos ataques** como el otro; si
ninguno domina, gana **KNN** (el conservador).

**Resultado (2026-11-17):** empate, 37/37 ataques bloqueados y 0 bloqueos sobre
legítimos cada uno → **KNN**. Queda escrito en `config/defensa.yaml` (vista D4,
`modelo: D4_KNN`) y el detalle en
`datos/modelos/dataset-v1/defensa/reproduccion/decision_d4.json`. Después de
cambiar `defensa.yaml` hay que reiniciar el controlador
(`docker compose restart controller`) para que precargue el modelo nuevo.

### 11.8 Evaluación del defensor en vivo

```bash
docker compose exec mininet pgucc generar --config config/experimento_defensa.yaml \
       --lote evaluacion --reintentos 2                                   # ~60 min
docker compose exec mininet pgucc mitigacion $(rutas de las sesiones válidas)   # pcap → mitigacion.json
./lab trainer pgucc evaluar-defensa --lote evaluacion                  # UNA vez
./lab trainer pgucc graficos                                           # 10_ y 11_ (PNG)
```
`evaluar-defensa` mide lo que el defensor **decidió en vivo**
(`decisiones.jsonl`), no la reproducción. Muestra:
- por vista: ataques detectados y bloqueados, tiempos de detección y de bloqueo
  desde el inicio real del ataque (mediana, p90, máximo), con intervalos por
  bootstrap de sesiones;
- **mitigación**: qué parte de los paquetes del ataque llegó a la víctima, en
  total y después del bloqueo;
- **falsos bloqueos** por rol y por hora de puerto, y avisos sobre servidores
  protegidos;
- control **vivo = reproducción** (reproduce cada sesión con los modelos que el
  defensor usó en ella), errores del defensor y ms por ciclo.

Tiene el mismo candado que `evaluar-final`: se niega a repetir sin
`--repetir "motivo"`. Resultado en
`datos/modelos/dataset-v1/defensa/evaluacion_evaluacion.json`.

**Resultado (2026-11-18):** 42 ataques; 93 % bloqueados [79–100 %]; bloqueo
mediano 3,1 s; a la víctima llegó el 10,9 % del ataque (0,049 % tras el
bloqueo); **0 falsos bloqueos** en 10 h de puerto; vivo = reproducción en 10/10.
Detalle y puntos débiles en `docs/PLAN_PARTE3.md` §5.7 y en la bitácora (24–26).

### 11.9 Modo escenario: las demos

Un escenario es un archivo YAML en `escenarios/` que dice **exactamente** qué
pasa, quién, contra quién y cuándo. El mismo archivo da siempre el mismo plan,
así que la demo sale igual cada vez:

```yaml
nombre: demo_syn
descripcion: SYN flood de 3 equipos contra el servidor web h10, con tráfico legítimo
duracion_s: 120
defensa: bloquear                    # bloquear | observar | ninguna
servidores_protegidos: [h10]         # opcional; por defecto, todos los destinos
legitimo:
  - {tipo: http, desde: h1, hacia: h10, inicio: 0, fin: 120, intervalo_s: 0.5}
  - {tipo: flash_crowd, desde: [h3, h4, h5], hacia: h12, inicio: 30, fin: 50, intervalo_s: 0.05}
ataques:
  - {tipo: syn_flood, desde: [h3, h7, h11], hacia: h10, inicio: 30, fin: 80, tasa_pps: 1500}
```
- Tipos de ataque: `syn_flood`, `ack_flood`, `synack_flood`, `udp_flood`,
  `icmp_flood`, `syn_flood_spoofed`, `syn_low_rate`.
- Tráfico legítimo: `http`, `ping`, `iperf_tcp`, `iperf_udp`, `flash_crowd`
  (este último con varios clientes).
- Hosts `h1`–`h12`. Los tiempos van en segundos desde el inicio.

```bash
./lab up                                                          # red + controlador con defensor
docker compose exec mininet pgucc escenario escenarios/demo_syn.yaml
docker compose exec mininet pgucc escenario escenarios/demo_syn.yaml --defensa ninguna   # el mismo ataque sin defensa
```
Muestra el escenario, lo corre (con captura y validación, como cualquier
sesión) y al final resume:
1. **qué hizo el defensor**: cada bloqueo y aviso, con el segundo en que pasó;
2. **mitigación** por atacante: paquetes que llegaron a la víctima antes y
   después del bloqueo, y lo que descartó cada regla;
3. **usuarios legítimos**: paquetes/s de cada cliente que llegan a su servidor,
   antes, durante y después de los ataques.

Las sesiones quedan en `datos/lotes/escenarios/` con `origen: escenario` y
nunca entran a un dataset.

| Demo | Qué muestra | Resultado (2026-11-18) |
|---|---|---|
| `demo_syn.yaml` | SYN flood de 3 equipos contra un servidor web con usuarios | Los 3 bloqueados a los 3,8 s; después, 0–1 paquetes de ~47 000 llegan a la víctima |
| `demo_spoofing_y_lento.yaml` | SYN flood con IP falsas y luego un SYN lento | Spoofing bloqueado a los 4,0 s (por puerto); SYN lento a los 7,8 s; el cliente web siguió a 12,5 pps antes, durante y después |
| `demo_sin_ataque.yaml` | Solo tráfico legítimo, con un flash crowd de 5 clientes | **Ningún bloqueo** |

### Recorrido de prueba de la Parte 3 (se amplía con cada incremento)

1. `./lab test` y `./lab trainer python3 -m unittest discover -s tests/unit -t .`:
   todo en `OK`. Las pruebas del motor cubren rachas, prioridad, reincidencia,
   protegidos y el modo observar. Las de los detectores comprueban que en vivo
   dan lo mismo que por lotes.
2. `./lab trainer pgucc umbrales-defensa --extra D4_KNN`: cinco filas. La columna
   `margen` queda entre `bajo` y `alto`.
3. `./lab trainer pgucc reproducir --lote entrenamiento --nombre humo`: 28
   sesiones en unos 30 s. Detecta y bloquea los ataques y no da falsos
   bloqueos. Son sesiones de entrenamiento: esto prueba el mecanismo, no el
   rendimiento.
4. `./lab up`, luego `./lab logs` (debe aparecer "Defensor: listo; modelos …")
   y `./lab verificar-controlador` (8 × IGUAL).
5. Una sesión con `--defensa observar` (11.4) y después `reproducir … --comparar`:
   todos los eventos iguales y ms por ciclo de un solo dígito de mediana.
6. La misma sesión con `--defensa bloquear`. Mientras corre, `dump-flows` muestra
   las reglas de prioridad 1000. Después, `pgucc mitigacion`: tras el bloqueo
   llegan ~0 paquetes del ataque a la víctima. Al final no queda ninguna regla
   de prioridad 1000.
7. `./lab trainer pgucc evaluar-defensa --lote evaluacion`: si ya se corrió, se
   niega a repetir. El JSON tiene `consistencia` con vivo = reproducción en
   todas las sesiones.
8. Las tres demos (11.9): bloqueos en ~4 s (~8 s el SYN lento), ~0 paquetes del
   ataque tras el bloqueo, usuarios legítimos sin cambios y ningún bloqueo en
   `demo_sin_ataque`.
