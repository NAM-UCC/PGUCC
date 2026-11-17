# Parte 2: entrenamiento, validación y elección de los modelos

> Estado: **aprobado** (2026-11-17), en construcción. Las decisiones de la sección 1
> las tomó el usuario el 2026-11-17. Hecho: 2.1–2.7. Parte 2 construida.

## 0. Qué entrega la Parte 2

Para cada vista D1–D4 de `dataset-v1`, un **modelo ganador** guardado y listo
para que el defensor lo cargue en la Parte 3. Además, la evidencia de que el
ganador es **auténtico** (no hace trampa) y **efectivo** (detecta ataques reales
con pocas falsas alarmas), lista para el documento de grado.

```
datos/datasets/dataset-v1/D?_*.csv
        │  solo lote = entrenamiento
        ▼
 validación por sesión (5 pliegues externos)
   └─ en cada pliegue: ajuste de hiperparámetros con pliegues internos por sesión
        │
        ▼
 8 modelos + líneas base  →  PR-AUC con intervalo  →  ganador por vista
        │                                            (empate → el más liviano)
        ├─ pruebas anti-fuga, robustez, análisis de errores, métricas por evento
        ▼
 umbral con ≤ 1 % de falsas alarmas  →  reentreno con las 28 sesiones
        │
        ▼
 evaluación final, UNA sola vez, en el lote de prueba (10 sesiones)
        │
        ▼
 datos/modelos/dataset-v1/<vista>/modelo.joblib + modelo.json + informe
```

## 1. Decisiones (usuario, 2026-11-17)

| Tema | Decisión |
|---|---|
| Estructura | **4 modelos binarios**, uno por vista D1–D4. Cada vista elige su ganador |
| Validación | **GroupKFold estratificado por sesión, 5 pliegues**, solo con el lote de entrenamiento. Las filas de una sesión nunca quedan a ambos lados. El lote de prueba no se toca hasta la evaluación final |
| Modelos | LR, Árbol, Random Forest, HistGradientBoosting, Gaussian NB, SVC, KNN, MLP. Se entrenan todos y **solo el mejor de cada vista** pasa a la prueba final y a la integración |
| Líneas base | Umbral simple sobre una feature (la mejor por vista). Todo modelo tiene que ganarle |
| Métrica | Elección por **PR-AUC**. Después, umbral de operación con **≤ 1 % de ventanas normales** marcadas como ataque: entre los umbrales que cumplen el tope, el de máximo recall y, a igualdad, el más alto, para no gastar falsas alarmas que no hacen falta (`nucleo/umbral.py`; corregido en 2.2) |
| Desbalance | **Pesos de clase** "balanced". En sklearn 0.24: `class_weight` en LR, DT, RF y SVC; pesos por fila al entrenar en HistGB y GNB; **KNN y MLP no admiten pesos** y se reporta así (verificado en 2.2). No se crean filas sintéticas ni se borran filas |
| Hiperparámetros | **Rejilla pequeña** (3–6 combinaciones por modelo) con **validación anidada**: el ajuste nunca ve la sesión con la que se evalúa |
| Features | Las **mismas 7**, sin contexto temporal. El contexto lo explora la LSTM |
| Víctima | Sigue siendo **negativa** (es lo que verá el defensor) y sus falsas alarmas se reportan aparte |
| Validaciones | Las cuatro: anti-fuga, robustez estadística, análisis de errores y métricas por evento (sección 4) |
| Entorno | **Jupyter + lógica en `pgucc`**. La lógica, probada, vive en el paquete. El notebook la usa para mostrar tablas y gráficos, y `pgucc entrenar` reproduce todo sin abrir Jupyter |
| Versiones | Se entrena con **scikit-learn 0.24 / Python 3.8**, las mismas versiones del controlador, para que el `.joblib` cargue en el defensor sin conversión |
| LSTM | **Experimento aparte**, en PyTorch (CPU) en su propio contenedor. No compite para el despliegue. Si queda **3.ª o mejor**, se revisa cómo darle datos en secuencia y cómo desplegarla |
| D3 en prueba | Hoy tiene solo 3 sesiones con ataque. **Se decide después de ver la validación**: si el intervalo sale demasiado ancho, se generan más sesiones de prueba **antes** de la evaluación final, sin haberla mirado |

## 2. Arquitectura

Se mantienen las reglas de la Parte 1. Lo nuevo:

| Módulo | Capa | Qué hace | Depende de |
|---|---|---|---|
| `nucleo/pliegues.py` | núcleo | Pliegues estratificados por sesión (sklearn 0.24 no trae `StratifiedGroupKFold`), externos e internos. Deterministas con semilla. Reparten primero el número de sesiones con positivos y luego los positivos | biblioteca estándar |
| `nucleo/protocolo.py` | núcleo | `config/modelado.yaml` validado (dataset, lotes, semilla, k, tope de FPR, vistas); aparte del experimento para no cambiar su sha256 | biblioteca estándar |
| `modelado/datos.py` | modelado | Carga de una vista con tipos y verificación, filtro por lote, `X, y, grupos`, conteos por sesión | pandas |
| `nucleo/eventos.py` | núcleo | Predicciones por ventana → eventos de ataque: % detectados, segundos hasta la primera detección, falsas alarmas por hora | biblioteca estándar |
| `nucleo/estadistica.py` | núcleo | Bootstrap por sesión (intervalos) y Wilcoxon pareado | biblioteca estándar |
| `modelado/catalogo.py` | modelado | Los 8 modelos + línea base, cada uno con su rejilla, su forma de balancear y su escalado (LR, SVC, KNN y MLP: log1p + estandarización dentro del pipeline; árboles y GNB no) | sklearn |
| `modelado/evaluacion.py` | modelado | Validación anidada → predicciones fuera de pliegue por modelo | sklearn, pandas, `nucleo` |
| `nucleo/umbral.py` | núcleo | Umbral con FPR ≤ 1 %, matriz de confusión y PR-AUC en biblioteca estándar (el defensor aplicará la misma regla; la PR-AUC coincide con la de sklearn) | biblioteca estándar |
| `modelado/autenticidad.py` | modelado | Modelo solo con metadatos y etiquetas barajadas | sklearn |
| `modelado/errores.py` | modelado | Desglose de errores por tipo, tasa del atacante (rx_pps), rol (víctima), tipo de tráfico (flash crowd) | pandas |
| `nucleo/eventos.py` | núcleo | Ventanas → eventos (ataques): % detectados, latencia, episodios de falsa alarma por hora | biblioteca estándar |
| `modelado/artefactos.py` | modelado | Guardar y cargar `modelo.joblib` + `modelo.json` | joblib |
| `cli.py` | entrada | `pgucc entrenar`, `pgucc evaluar-final` | `composicion` |
| `notebooks/01_datos_y_pliegues.ipynb`, `02_resultados.ipynb` | presentación | Exploración, tablas y gráficos (02 adelantado del 2.6 a pedido del usuario). **No tienen lógica propia** | `pgucc.modelado` |
| `modelado/graficos.py` | modelado | Los gráficos de resultados (matplotlib), usados por el notebook y por `pgucc graficos` (PNG) | matplotlib |
| `lstm/` | experimento | Secuencias de N ventanas por puerto, mismos pliegues y métricas | PyTorch |

`modelado/` es una capa nueva que puede usar numpy, pandas y sklearn. `nucleo/`
sigue usando solo la biblioteca estándar. `tests/unit/test_arquitectura.py` se
amplía para que lo haga cumplir.

**Contenedores nuevos** (perfil `train`, no arrancan con `./lab up`):
- `trainer`: Python 3.8 con scikit-learn 0.24.0, joblib 1.0.0, numpy 1.19.5,
  scipy 1.5.2, pandas 1.1.5, matplotlib y JupyterLab. Monta el repo en solo
  lectura y `datos/` con escritura.
- `lstm`: Python 3.10 con PyTorch CPU y pandas. Solo lee los datasets.

## 3. Protocolo de evaluación

1. **Datos:** la vista `D?` de `dataset-v1`, solo `lote == entrenamiento`
   (28 sesiones; D3 y D4 tienen positivos en 9 de ellas).
2. **Pliegues externos:** 5, por sesión y estratificados para que cada pliegue
   tenga sesiones con positivos. Semilla fija.
3. **En cada pliegue externo:** se ajustan los hiperparámetros con 3 pliegues
   internos por sesión (por PR-AUC), se reentrena con lo mejor y se predice el
   pliegue externo.
4. **Predicciones fuera de pliegue:** cada ventana de entrenamiento recibe una
   probabilidad de un modelo que nunca vio su sesión. De ahí salen todas las
   métricas.
5. **Ganador por vista** (regla ajustada el 2026-11-17, ver §4.1): se ordena por
   la **PR-AUC del peor pliegue**, para que un buen promedio no esconda un
   pliegue colapsado. Si dos modelos quedan a menos de 0,02, gana el de **menos
   falsas alarmas sobre la víctima** y, si siguen empatados, el **más liviano**
   (predicción por 1000 ventanas). La línea base puede ganar, y si gana se dice.
6. **Umbral:** el que da FPR ≤ 1 % sobre las predicciones fuera de pliegue del
   ganador.
7. **Modelo final:** el ganador, con sus hiperparámetros y su umbral, se
   reentrena con las 28 sesiones.
8. **Evaluación final:** una sola vez sobre el lote de prueba, con el umbral ya
   fijado. Los resultados se reportan tal cual salgan y **no se vuelve a elegir**.

## 4. Autenticidad y efectividad

| Prueba | Pregunta que responde | Cómo | Criterio |
|---|---|---|---|
| Modelo solo con metadatos | ¿Hay una pista escondida que no es el tráfico? | El ganador entrenado con `host, dpid, port, t_rel` | No le gana a la línea base. Si le gana, **hay fuga** y se para todo |
| Etiquetas barajadas | ¿El resultado puede salir por casualidad? | Se barajan las etiquetas de sesiones completas, 30 veces, y se repite la validación | p-valor < 0,05 |
| Bootstrap por sesiones | ¿Cuánto podría variar la métrica con otras sesiones? | 2000 re-muestreos de sesiones | Intervalo al 95 % en todas las tablas |
| Wilcoxon pareado | ¿El modelo gana de forma consistente o en una sola sesión? | Métrica por sesión contra la línea base | Se reporta W y p (solo con ≥ 5 sesiones con positivos) |
| Análisis de errores | ¿Dónde falla y por qué? | Falsos positivos por rol (víctima, legítimo, ocioso) y flash crowd. Falsos negativos por `attack_type` y por rango de `pps_real` | Tablas en el informe |
| Métricas por evento | ¿Sirve para defender? | % de ataques detectados, segundos hasta la primera detección, falsas alarmas por hora de tráfico normal | Tablas en el informe; son la base de la Parte 3 |

## 4.1 Hallazgos de 2.2 y verificaciones adelantadas (2026-11-17)

Tras 2.2 se revisaron los resultados (incluida una revisión externa) y se adelantó
parte del 2.4:

- **Pruebas anti-fuga adelantadas** (`pgucc autenticidad`): en las 4 vistas, el
  modelo con solo metadatos queda en la proporción de positivos (D3: 0,014 contra
  0,013) y por debajo de la línea base. Con las etiquetas desplazadas en el
  tiempo, LR y RF caen a PR-AUC 0,02–0,05 (p = 0,032 en todas, el mínimo con 30
  corridas). **El 1,000 de D3 no es fuga:** el atacante con IP falsa envía
  ~1600 pps de 54 B y recibe ~2 pps.
- **Árboles que fallan en un pliegue de D3** (PR-AUC 0,016): la sesión
  entrenamiento-001 ataca a 618 pps y las demás a 876–1689. Sin ella, el árbol
  corta por encima de 618 y no la reconoce. Es extrapolación.
- **Experimento con solo las 3 features de proporción** (`--features`, en
  `datos/modelos/dataset-v1/rapido-proporciones/`): mejora el peor pliegue de los
  árboles en D4 (RF 0,949 → 0,976; DT 0,34 → 0,61) y en D1 (RF 0,842 → 0,892),
  pero **no** arregla D3 (DT 0,016 → 0,379), porque `ratio_tx_rx_pkts` también
  depende de la tasa. Además empeora LR, SVC y MLP (D4 SVC 0,910 → 0,441) y a
  RF en D2 (0,961 → 0,837). Conclusión: no hay mejora general. Se mantienen las 7.
- **La víctima en floods TCP** responde con paquetes de 54–58 B a una tasa
  parecida a la del atacante. En D1, un tope de 1 % de falsas alarmas sobre la
  víctima deja a todos los modelos con recall ≤ 0,24. En D2–D4 la víctima casi
  no envía y el problema es menor.

**Decisiones del usuario (2026-11-17), tras estos hallazgos:**
1. Ganador por **peor pliegue**; empates (< 0,02) por falsas alarmas sobre la
   víctima y luego por liviandad (§3, paso 5).
2. **Víctima:** el tope de 1 % sigue siendo global. Las falsas alarmas sobre la
   víctima se reportan siempre y desempatan. **Requisito para la Parte 3:** el
   defensor no debe bloquear a la víctima (por ejemplo, confirmar antes de
   bloquear o mirar hacia dónde converge el tráfico).
3. **Features:** se mantienen las 7 para todos los modelos.

## 4.2 Resultado del 2.3 (validación anidada, 2026-11-17)

| Vista | Ganador | Peor pliegue | PR-AUC | Recall / precisión en el umbral | FP víctima | Por qué |
|---|---|---|---|---|---|---|
| D1 | DT (`max_depth=4`) | 0,858 | 0,910 | 0,988 / 0,902 | 146 | Empata con RF (0,840) y tiene menos FP sobre la víctima |
| D2 | MLP (64, 32) | 0,945 | 0,989 | 1,000 / 0,952 | 53 | Empata con RF (0,963, pero 308 FP sobre la víctima) |
| D3 | LR (`C=0,01`) | 1,000 | 1,000 | 1,000 / 1,000 | 0 | Seis modelos perfectos; LR es el más liviano |
| D4 | KNN (k = 45) | 0,927 | 0,968 | 1,000 / 0,945 | 1 | Empata con HGB (0,930, 67 FP sobre la víctima) |

A tener en cuenta para el 2.4:
- En D1, HGB tiene mejor PR-AUC global (0,966) y menos FP sobre la víctima (53)
  que DT, pero su peor pliegue (0,810) queda fuera del empate. Las diferencias
  de peor pliegue entre 0,81 y 0,86 pueden ser ruido: un pliegue son 5–6
  sesiones. El bootstrap del 2.4 dirá si son distinguibles.
- El ajuste no siempre mejora: con pliegues internos pequeños, MLP en D1 bajó
  de 0,767 a 0,546 en el peor pliegue. Eso también es un resultado honesto.
- KNN guarda las ~46 000 filas de entrenamiento (unos 2,6 MB) y predice 1000
  ventanas en ~17 ms. El defensor evalúa ~6 ventanas por segundo, así que no
  es un problema.

## 4.3 Resultado del 2.4 (robustez, 2026-11-17)

- **Todos los ganadores le ganan a la línea base** con intervalo de la diferencia
  lejos del 0 (D1 +0,44, D2 +0,77, D3 +0,71, D4 +0,87) y Wilcoxon por sesión
  significativo (D1 19/0/2, p < 0,001; D3 8/1/0, p = 0,008; D4 9/0/0, p = 0,004;
  D2 12/1/1, p < 0,001).
- **Pero varios modelos son indistinguibles del ganador** con 28 sesiones:
  - D1: DT 0,910 [0,80–0,98] contra HGB 0,966 [0,91–1,00]. Diferencia −0,053
    [−0,144 a +0,001], casi a favor de HGB. También RF, GNB, KNN, SVC y MLP.
  - D2: MLP indistinguible de RF, SVC y HGB.
  - D3: los seis perfectos son iguales. DT y HGB tienen intervalos anchos
    (0,44–1,00) por el pliegue que colapsa.
  - D4: KNN indistinguible de HGB, MLP, RF y DT.
- Consecuencia: el "peor pliegue" separa modelos por diferencias que el
  bootstrap no confirma. Eso importa sobre todo en D1, donde HGB tiene 53
  falsas alarmas sobre la víctima y DT tiene 146.
- Se probó una variante (empate = indistinguibles por bootstrap, luego
  víctima): en D1 elegía HGB, pero en D4 elegía DT con un pliegue de 0,663,
  porque con intervalos tan anchos casi todo empata. **Decisión del usuario
  (2026-11-17): se mantiene la regla acordada**, para no ajustarla después de
  ver los resultados. Se documenta que en D1 DT y HGB son estadísticamente
  equivalentes. El problema de la víctima lo resuelve el defensor (Parte 3).

## 4.4 Resultado del 2.5 (errores y eventos, 2026-11-17)

| Vista | Ganador | Ataques detectados | Episodios de falsa alarma por hora de puerto | Sobre quién caen las falsas alarmas |
|---|---|---|---|---|
| D1 | DT | 49/54 (91 %) | 0,44 | 113 ventanas, todas sobre la víctima |
| D2 | MLP | 43/43 (100 %) | 0,12 | 54 ventanas, todas sobre la víctima |
| D3 | LR | 27/27 (100 %) | 0 | ninguna |
| D4 | KNN | 26/26 (100 %) | 1,71 | 36 sobre atacantes en reposo y 7 sobre la víctima |

- **Ningún ganador da falsas alarmas sobre tráfico legítimo ni sobre el flash
  crowd.** Todas caen sobre la víctima o sobre atacantes que acaban de parar.
- **D1:** DT no detecta los 4 atacantes simultáneos de synack_flood de la
  sesión 001 (~1650 pps cada uno) ni un ack_flood lento (378 pps) de la 025. Con
  la misma métrica, HGB detecta 98 % con 0,28 episodios/h y RF detecta 100 %
  con 2,35 episodios/h.
- **Latencia 0 s en todos:** la primera ventana completa de ataque ya dispara.
  Es una cota inferior, porque la ventana de transición no está en el dataset.
  La latencia real (2–4 s) se mide en la Parte 3.

**Decisión del usuario (2026-11-17): D1 pasa a HGB, declarado.** La regla
elegía DT, pero el análisis por evento mostró que DT pierde un ataque completo
y el bootstrap ya los daba por equivalentes. Queda en
`config/decisiones_modelado.yaml` (versionado en git, con fecha y motivo), y la
evaluación final, los gráficos y `pgucc errores` usan el **modelo elegido**. Si
algún día la regla deja de elegir DT en D1, el sistema avisa en lugar de
aplicar la decisión a ciegas. Se decidió antes de tocar el lote de prueba.

**Modelos que van a la evaluación final:** D1 HGB, D2 MLP, D3 LR, D4 KNN.

## 4.5 Resultado del 2.6: evaluación final en el lote de prueba (2026-11-17)

Hecha una sola vez (commit del código: 74d582e). Los modelos cargan y predicen
igual en el controller (Python 3.8.15, scikit-learn 0.24.0).

| Vista | Modelo | PR-AUC [IC 95 %] | Línea base | Recall / precisión (validación) | FPR | Ataques | FA episodios/h | FP víctima |
|---|---|---|---|---|---|---|---|---|
| D1 | HGB | 0,992 [0,968–1,000] | 0,464 | 1,000 / 0,983 (0,988 / 0,928) | 0,08 % | 30/30 | 0,34 | 12 |
| D2 | MLP | 0,999 [0,998–1,000] | 0,419 | 1,000 / 0,988 (1,000 / 0,952) | 0,03 % | 15/15 | 0,11 | 4 |
| D3 | LR | 1,000 [1,000–1,000] | 0,062 | **0,533** / 1,000 (1,000 / 1,000) | 0 % | 3/3 (uno a los 24 s) | 0 | 0 |
| D4 | KNN | 0,961 [0,869–1,000] | 0,127 | 0,919 / 0,935 (1,000 / 0,940) | 0,14 % | 13/13 | 2,48 | 0 |

- Todos los modelos le ganan a la línea base con intervalos de la diferencia
  lejos del 0, y **detectan todos los ataques de prueba (61/61)**.
- **D3, recall 0,533:** la sesión prueba-001 ataca a 371 pps, más lento que
  cualquier sesión de D3 del entrenamiento (mín. 618). La LR la puntúa
  0,83–0,86, muy por encima de toda ventana normal (máx. 0,54), pero el umbral
  quedó en 0,888, el borde inferior de los ataques vistos. La regla del umbral
  (2.2: máximo recall y, a igualdad, el más alto) **no deja margen** hacia
  ataques más suaves. No se corrige aquí porque sería ajustar con el lote de
  prueba.
- D3 tiene solo 3 sesiones con ataque en prueba: su evidencia es la más débil
  (decisión del usuario: se reporta con intervalo, sin lote extra).

**Requisitos que pasan a la Parte 3 (defensor):**
1. No bloquear a la víctima (§4.1).
2. **Umbral con margen:** elegirlo dentro del hueco entre la ventana normal más
   alta y el ataque más bajo (por ejemplo, en el punto medio), no en el borde.
   Se valida con datos nuevos de la Parte 3, no con este lote de prueba.
3. **Tasas fuera de rango:** los ataques más lentos que los del entrenamiento
   son el punto débil (árboles en D3 de validación, umbral de la LR en prueba).
   Conviene que el generador de la Parte 3 incluya tasas más bajas.

## 4.6 Resultado del 2.7: LSTM (2026-11-17)

LSTM de una capa (32 neuronas) sobre las últimas 8 ventanas (16 s), 12 épocas,
pos_weight para el desbalance, configuración fija. Mismos pliegues, umbral y
métricas que el resto. ~20 s por vista.

| Vista | Puesto | Peor pliegue | PR-AUC | Ataques | FA/h | FP víctima | Elegido (peor pliegue) |
|---|---|---|---|---|---|---|---|
| D1 | 7/10 | 0,603 | 0,892 | 54/54 | 3,75 | 245 | HGB (0,810) |
| D2 | 4/10 | 0,870 | 0,897 | 43/43 | 1,51 | 183 | MLP (0,945) |
| D3 | 7/10 | 0,990 | 0,998 | 27/27 | 4,30 | 5 | LR (1,000) |
| **D4** | **1/10** | **0,999** | **0,999** | 26/26 | **0,56** | 9 | KNN (0,927; 1,71 FA/h) |

- **D4 (baja tasa): la LSTM es la mejor**, y la diferencia es real. El bootstrap
  contra KNN da +0,029 [+0,012 a +0,072], un intervalo que no cruza el 0.
  Con etiquetas desplazadas cae a 0,034 (máximo 0,040; p = 0,091, el mínimo
  con 10 corridas). Explicación física: un SYN lento a 10–50 pps parece
  tráfico normal en una ventana suelta, pero persiste en el tiempo.
- En las demás vistas no aporta: los floods ya se ven en una sola ventana y la
  LSTM confunde más a la víctima.
- Fuga propia de la LSTM descartada: la columna `presente` (ventana anterior
  ausente) sola da PR-AUC = azar (0,016). La ventana anterior falta en el
  3,5 % de los positivos y en el 3,5 % de los negativos.
**Decisión del usuario (2026-11-17): D4 pasa a la LSTM, declarada** en
`config/decisiones_modelado.yaml` (la regla elegía KNN). Se exportó a numpy
(`pgucc/lstm/numpy_red.py`): corre en el controller sin PyTorch y da lo mismo
que PyTorch (< 1e-7). Se evaluó una vez en el lote de prueba con
`--repetir` (el resultado de KNN queda en el historial de `D4_prueba.json`):

| D4 en prueba | PR-AUC [IC 95 %] | Recall | Precisión | FPR | Ataques | FA episodios/h | FA sobre legítimos |
|---|---|---|---|---|---|---|---|
| KNN (regla) | 0,961 [0,869–1,000] | 0,919 | 0,935 | 0,14 % | 13/13 | 2,48 | 0 (20 sobre atacantes en reposo) |
| **LSTM (elegida)** | 1,000 [0,999–1,000] | 1,000 | 0,878 | 0,30 % | 13/13 | 4,39 | **33** (21 pings sostenidos) |

- La LSTM ordena mejor y no pierde ninguna ventana de ataque, pero en prueba
  da **falsas alarmas sobre usuarios legítimos**, algo que ningún otro modelo
  elegido hizo. Casi todas son pings sostenidos (~5 pps de ~90 B): el mismo
  patrón "pocos paquetes chicos, sin parar" que aprendió para el SYN lento. En
  validación eran 0,56 episodios/h y en prueba 4,39.
- No se vuelve a KNN mirando este resultado: eso sería elegir con el lote de
  prueba. **Requisito para la Parte 3:** comparar KNN y LSTM en D4 con sesiones
  **nuevas** (en vivo), y decidir allí cuál bloquea, o si la LSTM solo alerta y
  KNN confirma.

## 5. Incrementos (cada uno termina probado y con commit, y actualiza GUIA.md)

| # | Incremento | Criterio de terminado |
|---|---|---|
| 2.1 | Contenedor `trainer` + carga de vistas + `nucleo/pliegues.py` | `./lab jupyter` abre JupyterLab. Pruebas: ninguna sesión en dos pliegues, cada pliegue con positivos y pliegues idénticos con la misma semilla en 3.8 y 3.14 |
| 2.2 | Catálogo de modelos + líneas base + evaluación simple (sin ajuste) + umbral | `pgucc entrenar --vista D1 --rapido` da PR-AUC y FPR por modelo. Prueba con datos sintéticos: un modelo perfecto da PR-AUC 1 y uno al azar ≈ proporción de positivos |
| 2.3 | Validación anidada con rejillas + elección del ganador | Las 4 vistas evaluadas. Tiempo total medido. Prueba: el ajuste nunca recibe filas de la sesión de evaluación |
| 2.4 | Autenticidad: metadatos, etiquetas barajadas, bootstrap, Wilcoxon | Prueba con un dataset sintético **con fuga plantada**: la prueba de metadatos la detecta |
| 2.5 | Efectividad: análisis de errores + métricas por evento | Prueba: con una secuencia de predicciones conocida, el % detectado y la latencia dan lo esperado |
| 2.6 | Notebook + informe + guardar ganadores + `pgucc evaluar-final` | Notebook ejecutado de punta a punta. `modelo.joblib` carga **dentro del contenedor controller**. Evaluación final hecha una sola vez y registrada |
| 2.7 | LSTM (experimento aparte) | Mismos pliegues y métricas; puesto en la tabla comparativa |

Antes de 2.6 se mira el intervalo de D3 y se decide si hacen falta más sesiones
de prueba.

## 6. Qué queda en disco

```
datos/modelos/dataset-v1/
  validacion/<vista>.csv          predicciones fuera de pliegue por modelo
  validacion/<vista>.json         métricas, intervalos, rejillas elegidas, tiempos
  autenticidad/<vista>.json       fuga por metadatos, p-valor de etiquetas barajadas, Wilcoxon
  <vista>/modelo.joblib           el ganador reentrenado con las 28 sesiones
  <vista>/modelo.json             modelo, hiperparámetros, umbral, features, versiones, huella del dataset
  final/<vista>.json              evaluación en el lote de prueba (se escribe una sola vez)
  informe.html                    resumen para el documento
```

## 7. Riesgos

| Riesgo | Plan |
|---|---|
| **SVC** con unas 46 000 filas y validación anidada puede tardar horas en la VM | Se mide en 2.2. Si pasa de unos 30 min por vista, se propone entrenar solo el SVC con una muestra de normales (los positivos completos) y se reporta. **Requiere tu aprobación** |
| **KNN** guarda todas las filas y en el controlador sería pesado | Si gana, se reporta el costo de inferencia. El desempate por liviandad ya lo favorece poco |
| D3 y D4 con positivos en solo 9 sesiones de entrenamiento | Pliegues estratificados para que cada uno tenga positivos. Intervalos honestos |
| sklearn 0.24 es de 2020 | Todo lo necesario existe. `HistGradientBoosting` requiere `enable_hist_gradient_boosting`, y lo que falte se escribe en `nucleo/` |
| La LSTM necesita secuencias continuas por puerto y la fusión quitó las ventanas de transición y con huecos | En 2.7 se arman las secuencias desde los `maestro.csv` de cada sesión, con las mismas reglas de exclusión al evaluar |
