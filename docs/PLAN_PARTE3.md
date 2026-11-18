# Parte 3: el defensor en vivo

> Estado: **terminada** (2026-11-18). Incrementos 3.1–3.8 hechos; resultados en §5.1–5.8. Las decisiones de la
> sección 1 las tomó el usuario el 2026-11-17.

## 0. Qué entrega la Parte 3

Una app Ryu que, cada 2 s, lee los contadores de los puertos de borde, calcula
las mismas 7 features del entrenamiento, consulta los 4 modelos (D1–D4) y,
cuando una alarma se confirma, **bloquea al atacante** con una regla DROP en su
leaf. Además, la medición de cuánto sirve: tiempo de detección, tiempo de
bloqueo, falsos bloqueos y cuánto ataque deja de llegar a la víctima, con
sesiones **nuevas**.

```
 colector (cada 2 s) ──► features (las mismas) ──► 4 detectores ──► motor de decisiones ──► DROP en el leaf
                                                   D1 HGB          rachas de confirmación    hard_timeout,
                                                   D2 MLP          servidores protegidos     se duplica si
                                                   D3 LR           bloqueo por protocolo     reincide
                                                   D4 LSTM / KNN   modo observar / bloquear
                                                                   │
                                                                   └─► decisiones.jsonl (todo queda registrado)
```

## 0.1 Modelo de amenaza (acordado el 2026-11-17)

**Dónde está el atacante:** **dentro** de la red. Es un equipo conectado a un
puerto de acceso de un leaf: una máquina comprometida que forma parte de una
botnet, un inquilino malicioso de una nube privada o un equipo interno
infectado que ataca a un servidor de la misma red (tráfico este-oeste en un
centro de datos spine-leaf).

**Qué hace el defensor:** actúa **solo sobre los switches propios** (los que
administra el controlador). La regla de bloqueo se instala en el leaf **propio**
donde está conectado el atacante:

```
prioridad 100 (más que el reenvío) · entra por el puerto P · IPv4 · protocolo de la familia → DROP · vence sola (hard_timeout)
```

No toca el equipo del atacante. Es lo mismo que una lista de acceso (ACL) o el
aislamiento de un equipo comprometido que haría un administrador, pero
automático y en segundos.

**Supuestos:**
1. Cada equipo tiene su propio puerto de acceso. Si varios equipos comparten un
   puerto (por ejemplo, detrás de un switch no administrado), el bloqueo los
   corta a todos.
2. Los servidores a proteger se conocen de antemano y nunca se bloquean.

**Fuera del modelo (limitación declarada):** los ataques que llegan **desde
Internet**. Todos entran por el puerto del enlace con el proveedor, y
bloquearlo cortaría toda la conectividad: completaría el ataque. Ahí habría que
filtrar por IP de origen en el borde (inútil si las IP son falsas, como en D3)
o mitigar antes de que llegue a la red, con el proveedor (servicios de limpieza
de tráfico, *blackholing*, BGP FlowSpec). En ningún caso se actúa sobre equipos
ajenos.

## 1. Decisiones (usuario, 2026-11-17)

| Tema | Decisión |
|---|---|
| Base | **Se trae el motor de proyecto-grado** (`defensa/motor.py`, `politicas.yaml`) y se adapta a PGUCC: núcleo puro y probado, app Ryu como adaptador |
| Víctima | **Lista de servidores protegidos**: nunca se bloquean, solo alertan. En cada sesión son los hosts que hacen de servidor (en una red real se conocen de antemano). Cubre el requisito 1 de la Parte 2 |
| Confirmación | **2 ventanas seguidas** (~4 s) para D1–D3 y **4** para D4, que se parece más al tráfico normal. Una ventana sin alarma corta la racha |
| Umbral | **Punto medio del hueco**: si entre la ventana normal más alta y el ataque más bajo hay hueco (con FPR ≤ 1 %), el umbral va al medio; si no hay hueco, queda la regla actual. Se calcula solo con las predicciones fuera de pliegue del entrenamiento, antes de ver datos nuevos. Cubre el requisito 2 |
| D4 | **Se decide con un lote de AJUSTE** entre KNN y LSTM, con una regla fijada ahora: gana el de **menos bloqueos sobre hosts legítimos** siempre que bloquee **al menos tantos ataques** como el otro; si ninguno domina, gana KNN (más conservador). Cubre el requisito 4 |
| Dónde corre | **App Ryu dentro del controlador**, junto al colector. Se instala scikit-learn 0.24 en la imagen (apk, ya probado) |
| Lote nuevo | Otra semilla, **ataques más lentos** incluidos (requisito 3). **6 sesiones de ajuste + 10 de evaluación** (~1 h 30 min de VM) |
| Modo observar | Se calcula **sin VM**, reproduciendo los port stats grabados en el motor (que es puro). También sobre sesiones de la Parte 1 |
| Escenarios | **Archivo YAML** (`escenarios/*.yaml`): qué ataque, quién, contra quién y en qué segundo. Reproducible. Nunca entra a un dataset |
| Alcance | El área del proyecto es todo lo de las Partes 1 y 2 **más la integración de los modelos para que funcionen en vivo** (esta parte) |
| Modelo de amenaza | Atacante dentro de la red, con su propio puerto de acceso; el defensor actúa solo sobre switches propios (§0.1). Los ataques desde Internet quedan como limitación |
| Monitoreo visual | **No es parte de esta área.** Grafana y los paneles en vivo le corresponden a otra área del proyecto. Lo que sí queda aquí: `decisiones.jsonl` (de donde un panel puede leer) y el informe final (tablas y gráficos estáticos para la tesis) |

## 2. Cómo decide el defensor (motor)

Reglas, heredadas de proyecto-grado y ajustadas:

1. **Racha:** una vista confirma cuando su detector alarma `confirmar` ventanas
   seguidas en el mismo puerto (2 para D1–D3, 4 para D4).
2. **Bloqueo por protocolo** en el puerto del atacante, con lo mínimo que frena
   a esa familia: D1 → tcp; D2 → udp + icmp; D3 → todo IP (las IP de origen son
   falsas); D4 → tcp. El host conserva lo demás (y siempre ARP).
3. **Temporal:** el bloqueo dura `duracion_s` (30 s; D3 y D4, 60 s) con
   `hard_timeout`. Si al vencer el host vuelve a confirmar, es reincidencia y
   el bloqueo dura el doble, hasta 480 s.
4. **Prioridad** D3 → D2 → D1 → D4: si varias vistas confirman a la vez, la más
   amplia bloquea primero y las demás no repiten lo ya cubierto.
5. **Servidores protegidos:** alertan, nunca se bloquean.
6. **Modo observar:** decide igual pero no aplica nada (`aplicar = false`).

Todo queda en `decisiones.jsonl`: por ventana y puerto, puntajes, alarmas,
rachas y acciones (alerta, bloqueo, fin de bloqueo, protegido).

## 3. Arquitectura (sigue las reglas de PGUCC)

| Módulo | Capa | Qué hace |
|---|---|---|
| `nucleo/motor.py` | núcleo | Motor de decisiones puro (rachas, políticas, prioridad, temporizadores, protegidos, modos). Biblioteca estándar |
| `nucleo/umbral.py` | núcleo | + `umbral_con_margen` (punto medio del hueco) |
| `nucleo/defensa_config.py` | núcleo | `config/defensa.yaml` validado |
| `defensa/detectores.py` | inferencia | Un detector por vista con la misma interfaz. Carga `final/<vista>/` (sklearn o LSTM en numpy). La LSTM guarda las últimas 8 ventanas de cada puerto. **Sin pandas**, porque corre en el controller |
| `defensa/ventanas_vivo.py` | inferencia | Contadores acumulados → deltas de 2 s → `features.calcular` (la MISMA función del entrenamiento) |
| `ryu_apps/defensor.py` | app Ryu | Escucha las respuestas de port stats, consulta, decide y aplica `OFPFlowMod` DROP |
| `casos/reproducir.py` | caso de uso | Modo observar sin VM: port stats grabados → motor → decisiones |
| `casos/evaluar_defensa.py` | caso de uso | Métricas por ataque y falsos bloqueos, a partir de etiquetas, decisiones y pcap |
| `config/defensa.yaml` | config | Políticas, modelos y umbrales por vista, modo |
| `config/experimento_defensa.yaml` | config | Lote nuevo (semilla nueva, tasas más bajas, ajuste + evaluación) |
| `escenarios/*.yaml` | config | Escenarios de demo |

El generador avisa al defensor, por la misma señal `sesion_activa.json`,
**qué hosts son servidores** en esa sesión y en qué carpeta escribir
`decisiones.jsonl`. Las sesiones con defensa llevan `defensa_activa: true` y
`origen: defensa`, así que la fusión de la Parte 1 las rechaza.

## 4. Cómo se mide (por sesión del lote nuevo)

| Métrica | Cómo |
|---|---|
| **Tiempo de detección** | Primera alarma confirmada sobre el atacante − inicio REAL del ataque (de `etiquetas.jsonl`). Incluye la ventana de transición que la Parte 2 no veía, así que es la latencia real |
| **Tiempo de bloqueo** | Momento en que se instala el DROP − inicio del ataque |
| **Ataques bloqueados** | % de ataques con al menos un bloqueo sobre su atacante |
| **Mitigación** | Paquetes del ataque que **llegan** a la víctima (pcap del puerto de la víctima, con la firma de la Parte 1) contra los que **envía** el atacante (pcap de su puerto). Con defensa debería caer a ~0 tras el bloqueo |
| **Falsos bloqueos** | Bloqueos sobre hosts que no atacaban en ese momento: cuántos, sobre quién (legítimo, servidor, atacante en reposo) y cuánto duraron |
| **Servidores protegidos** | Cuántas alertas sobre servidores se convirtieron en "protegido" y no en bloqueo |
| **Consistencia** | El defensor en vivo y la reproducción sin VM de la misma sesión deben dar las mismas decisiones (control de que no hay diferencias entre el código en vivo y el evaluado) |

Todo con intervalos por bootstrap de sesiones, y el lote de evaluación se mide
**una sola vez**, igual que en la Parte 2.

## 5. Incrementos (cada uno probado, con commit, GUIA.md y bitácora al día)

| # | Incremento | Criterio de terminado |
|---|---|---|
| 3.1 | Motor puro + `defensa.yaml` + umbral con margen + detectores (sklearn, LSTM en numpy, estado por puerto). KNN de D4 re-finalizado para competir | Pruebas del motor (rachas, prioridad, reincidencia, protegidos, observar). Umbrales con margen calculados con entrenamiento: D3 queda en el hueco. Detectores dan los mismos puntajes que `final/` |
| 3.2 | Reproducción sin VM (`pgucc reproducir`) | Corre de punta a punta sobre sesiones grabadas con el mismo camino que el defensor en vivo. **Cambio:** la prueba de humo se hace sobre el lote de ENTRENAMIENTO, no sobre el de prueba de la Parte 1, para que nada de ese lote influya en la elección de D4 |
| 3.3 | Imagen del controller con sklearn 0.24 + app `defensor` en modo observar | Sesión en vivo con `decisiones.jsonl`; vivo = reproducción de la misma sesión. Lag del controller medido (cada ventana procesada en < 2 s) |
| 3.4 | Bloqueo real (`OFPFlowMod` DROP por protocolo, temporal, reincidencia) | En una sesión corta: tras el bloqueo, el pcap de la víctima deja de recibir el ataque y el tráfico legítimo sigue. Al vencer, la regla desaparece sola |
| 3.5 | `experimento_defensa.yaml` + lotes `ajuste` (6, se graban en modo observar) y `evaluacion` (10, en modo bloquear) | Planes con tasas más bajas, sin huellas compartidas con los lotes de la Parte 1. Lote de ajuste grabado |
| 3.6 | Ajuste: KNN contra LSTM en D4 (reproducción sobre el lote de ajuste, con la regla de la sección 1) | Decisión escrita en `config/defensa.yaml` antes de grabar el lote de evaluación |
| 3.7 | Evaluación del defensor (una vez) sobre el lote de evaluación | Tabla final: detección, bloqueo, mitigación y falsos bloqueos con IC. Gráficos estáticos para la tesis |
| 3.8 | Modo escenario (YAML) + 2–3 escenarios de demo | `pgucc escenario escenarios/demo_syn.yaml` reproduce la demo igual cada vez |

## 5.1 Resultado del 3.1 (2026-11-17)

- `nucleo/motor.py` (puro), `nucleo/defensa_config.py` + `config/defensa.yaml`,
  `nucleo/umbral.umbral_con_margen`, `defensa/detectores.py` (sin pandas).
- KNN de D4 finalizado como candidato (`final/D4_KNN`).
- Umbrales con margen (puntajes fuera de pliegue del entrenamiento):

| Carpeta | Modelo | Umbral anterior | Con margen | Hueco (bajo – alto) |
|---|---|---|---|---|
| D1 | HGB | 0,657 | 0,569 | 0,480 – 0,657 |
| D2 | MLP | 0,681 | 0,677 | 0,673 – 0,681 |
| D3 | LR | 0,888 | **0,777** | 0,667 – 0,888 |
| D4 | LSTM | 0,800 | 0,792 | 0,784 – 0,800 |
| D4_KNN | KNN | 0,689 | 0,667 | 0,644 – 0,689 |

- Detectores en vivo (ventana por ventana) = cálculo por lotes de la Parte 2:
  diferencia ≤ 6e-16 en sklearn y ≤ 6e-8 en la LSTM (float32).
- **No se usa el lote de prueba de la Parte 2 para afirmar que el margen
  "arregla" D3.** Eso se medirá con el lote nuevo.

## 5.2 Resultado del 3.2 (2026-11-17)

- `defensa/ventanas_vivo.py`, `defensa/reproducir.py`, `nucleo/defensa_eval.py`
  y `pgucc reproducir`.
- Prueba de humo sobre las 28 sesiones de **entrenamiento** (30 s, sin VM). Los
  modelos se entrenaron con ellas, así que **no mide rendimiento**, solo que el
  mecanismo funciona: 150 ataques; detección mediana 1–2 s (máximo 3,5 s);
  bloqueo mediano 3–4 s en D1–D3 y 7 s en D4 (4 ventanas); 0 falsos bloqueos;
  6 avisos sobre servidores protegidos que no se bloquearon.

## 5.3 Resultado del 3.3 (2026-11-17)

- La imagen del controller trae scikit-learn 0.24. El colector publica
  `EventoMuestras` y la app `defensor` decide en vivo y escribe
  `decisiones.jsonl`. `pgucc sesion --defensa … --guardar-en …` y
  `reproducir --comparar`.
- **Vivo = reproducción:** en dos sesiones de 200 s, 189/189 y 135/135 eventos
  iguales, las 1212 ventanas comparadas y diferencia de puntaje ≤ 5,6e-16.
- **Costo:** 2,4–2,5 ms por ciclo de mediana y 75 ms como máximo, frente a
  2000 ms disponibles.
- Corregido: cargar modelos al empezar la sesión atrasaba al colector
  (bitácora, 18). Ahora se cargan al arrancar (693 ms).
- En modo observar, la sesión de prueba habría bloqueado a los 4 atacantes
  (D2 a los 2,8–3,4 s y D4 a los 6,4–7,6 s), con 0 falsos bloqueos y el servidor
  protegido intacto.

## 5.4 Resultado del 3.4 (2026-11-17)

Sesión de 200 s (SYN lento con 2 atacantes + icmp_flood con 2 atacantes),
defensa en modo **bloquear**:

| Ataque | Bloqueo a los | Llegan antes del bloqueo | Llegan después | Frenado en total |
|---|---|---|---|---|
| h10 syn_low_rate | 6,3 s | 260 / 260 | **0 / 1822** | 87,5 % |
| h11 syn_low_rate | 6,3 s | 260 / 260 | **1 / 1823** | 87,5 % |
| h1 icmp_flood | 4,0 s | 1735 / 1735 | **1 / 22 191** | 92,7 % |
| h11 icmp_flood | 4,0 s | 1728 / 1730 | **2 / 22 229** | 92,8 % |

- Las reglas vencieron solas (`hard_timeout`, con cuenta de paquetes
  descartados) y al final no quedó ninguna. 0 falsos bloqueos. Vivo =
  reproducción (149/149). Máximo 145 ms por ciclo.
- **Hallazgo (bitácora 20):** durante el icmp_flood también confirmaron D1 y D3,
  y D3 cortó todo el IP de los atacantes. Las vistas excluyeron las otras
  familias al entrenar, así que sus modelos no saben que un icmp_flood "no es
  suyo". Los bloqueos son más amplios de lo necesario, pero siempre sobre
  atacantes. Se medirá en 3.7.

## 5.5 Resultado del 3.5 (2026-11-17)

- `config/experimento_defensa.yaml`: semillas 303 (ajuste) y 404 (evaluación),
  floods desde 100 pps y SYN lento desde 5 pps. Ajuste: cada tipo en 2
  sesiones; evaluación: en 3. Las dos tienen una sesión sin ataques. 0 huellas
  compartidas con la Parte 1.
- **Lote de ajuste grabado:** 6/6 sesiones válidas al primer intento, en
  31 min, con el defensor observando.
- Un primer intento se descartó por un error de coordinación (dos redes a la
  vez; bitácora 21).

## 5.6 Resultado del 3.6: D4 = KNN (2026-11-17)

Reproducción del lote de ajuste (6 sesiones, 37 ataques) con cada candidato en
D4:

| Candidato | Ataques bloqueados | Bloqueos sobre legítimos | Otros falsos bloqueos |
|---|---|---|---|
| LSTM | 37 / 37 | 0 | 0 |
| KNN | 37 / 37 | 0 | 0 |

**Regla (fijada antes y commiteada como código en 88e39d4):** ninguno domina →
gana el conservador, **KNN**. Escrito en `config/defensa.yaml` antes de grabar
el lote de evaluación.

- En este lote ninguno de los dos se confundió con los pings que hicieron fallar
  a la LSTM en la Parte 2: el lote de ajuste no logró discriminarlos, y en ese
  caso la regla protege el lado conservador.
- **Vivo = reproducción en las 6 sesiones** (1516 eventos, todos iguales).
- Tiempos con el defensor completo: detección mediana 0,4–2,6 s según la vista
  y bloqueo mediano 2,4–3,7 s en D1–D3 y 7,6 s en D4.
- Corregida la métrica de "bloqueado" (bitácora 22).

## 5.7 Resultado del 3.7: evaluación del defensor en vivo (2026-11-18, una sola vez)

Lote `evaluacion`: 10 sesiones nuevas (semilla 404, ataques más lentos), 42
ataques, defensor **bloqueando**: D1 HGB, D2 MLP, D3 LR, D4 KNN. Código de
evaluación commiteado antes de ver el lote (fb9fab3; arreglo de un hilo 0acac0f).

| Vista | Ataques | Detectados | Bloqueados [IC 95 %] | Detección (mediana) | Bloqueo (mediana [IC], p90) |
|---|---|---|---|---|---|
| D1 floods TCP | 16 | 100 % | 100 % | 1,4 s | 3,3 s [0,0–3,6], p90 3,6 s |
| D2 volumétricos | 9 | 100 % | **67 %** [50–100 %] | 1,3 s | 3,9 s [2,4–4,1], p90 4,1 s |
| D3 spoofing | 6 | 100 % | 100 % | 0,7 s | 2,6 s [0,0–2,7], p90 2,7 s |
| D4 baja tasa | 11 | 64 %* | 100 % | 1,5 s | 7,4 s [3,7–7,4], p90 8,2 s |
| **Total** | **42** | **90 %** | **93 %** [79–100 %] | **1,4 s** | **3,1 s** [2,7–3,6], p90 7,5 s |

\* D4 detectó con su propio modelo 7 de 11, pero los 11 quedaron bloqueados: 4
porque el atacante ya estaba bloqueado al empezar y 4 por otra vista.

- **Mitigación:** a la víctima llegó el **10,9 %** [5–20 %] de los paquetes del
  ataque (273 291 de 2 506 683). **Tras el bloqueo, el 0,049 %** (955 de
  1 962 190). Casi todo lo que llegó son los 3 icmp_flood no bloqueados
  (bitácora 24).
- **Falsos bloqueos: 0** en 10 h de puerto (0 sobre legítimos). Avisos sobre
  servidores protegidos: 0.
- **Vivo = reproducción en 10/10 sesiones.** 0 errores del defensor. Costo:
  2,8 ms por ciclo de mediana y 25 ms como máximo.
- 12 de 42 ataques se bloquearon por otra vista (bitácora 20) y 10 empezaron con
  el atacante ya bloqueado (reincidencia).
- **Puntos débiles encontrados** (bitácora 24 y 25): (1) el MLP de D2 no detecta
  icmp_flood > 1500 pps; (2) mientras bloquea, el detector queda ciego y el
  bloqueo de D4 puede vencer antes de que termine un ataque largo (~7 % de 5 SYN
  lentos pasó).

## 5.8 Resultado del 3.8: modo escenario (2026-11-18)

`nucleo/escenario.py` convierte un YAML en un Plan normal (misma maquinaria,
etiquetas, captura y validación). Se corre con `pgucc escenario ARCHIVO`, que
resume qué hizo el defensor, la mitigación y el tráfico de los usuarios
legítimos. Tres demos en `escenarios/`:

| Demo | Resultado |
|---|---|
| `demo_syn` | 3 atacantes bloqueados a los 3,8 s; tras el bloqueo llegan 0–1 de ~47 000 paquetes por atacante |
| `demo_spoofing_y_lento` | Spoofing bloqueado a los 4,0 s, por puerto (todo IP); SYN lento a los 7,8 s y 0 paquetes después. Cliente web: 12,5 pps antes, durante y después |
| `demo_sin_ataque` | Flash crowd de 5 clientes (~107 pps c/u): **ningún bloqueo** |

## 6. Riesgos

| Riesgo | Plan |
|---|---|
| La inferencia de 4 modelos sobre 12 puertos tarda más de 2 s en el controller | **Medido en 3.3:** 2,5 ms de mediana y 75 ms como máximo por ciclo |
| Bloquear un puerto también corta el tráfico **legítimo** de ese host | Por eso el bloqueo es por protocolo, temporal, y nunca sobre servidores protegidos. Se mide en los falsos bloqueos |
| Un ataque con IP falsa (D3) no se puede atribuir por IP | Se bloquea por **puerto de entrada**, no por IP de origen |
| Con el bloqueo puesto, el puerto del atacante sigue recibiendo paquetes (el switch los descarta después de contarlos) | Las features siguen viendo el ataque, así que la reincidencia funciona. La mitigación se mide en la víctima |
| La víctima no está en la lista de protegidos (en una red real puede pasar) | Limitación declarada. El lote de evaluación mide cuántas veces el defensor habría intentado bloquear a un servidor |
| 4 ventanas de confirmación en D4 dan 8 s de latencia | Es el costo de no cortar legítimos. Se reporta |
