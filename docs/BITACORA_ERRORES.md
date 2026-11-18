# Bitácora de errores, equivocaciones y hallazgos

> Registro honesto de lo que salió mal o se corrigió durante el proyecto: qué
> pasó, cómo se detectó, qué impacto tuvo, cómo se resolvió y qué se aprendió.
> Sirve para la documentación de la tesis (capítulos de metodología,
> limitaciones y lecciones aprendidas). Se actualiza en cada parte.
>
> Incluye los errores propios del asistente (Claude), marcados como tales.

**Tipos:** 🧭 de método o diseño (cambian conclusiones) · 🐛 de código ·
🖥️ de entorno · 🔍 hallazgo sobre los datos (no es un error, pero cambió el
plan).

## Resumen

| # | Parte | Tipo | Qué | ¿Afectó resultados publicados? |
|---|---|---|---|---|
| 1 | 1.3 | 🖥️ | La VM se congelaba con 6 vCPU | No: se detectó antes de grabar el dataset |
| 2 | 1.3 | 🐛 | El vigilante de lag no veía los congelamientos | No: corregido antes del dataset |
| 3 | 1.4 | 🖥️ | El colector Ryu corre sin root y no podía escribir | No |
| 4 | 1.5 | 🔍 | hping3 entrega 0,5–0,7× la tasa pedida | Sí, y se resolvió por diseño: se reporta la tasa real |
| 5 | 1.4 | 🖥️ | `ErrorMsg 1,5` del controlador | No (inofensivo, sin investigar a fondo) |
| 6 | 2.2 | 🧭 | La regla del umbral gastaba todas las falsas alarmas permitidas | No: corregido antes de elegir modelos |
| 7 | 2.2 | 🔍 | Los árboles no extrapolan a tasas no vistas (D3) | Cambió la regla del ganador |
| 8 | 2.2 | 🔍 | La víctima se parece al atacante en floods TCP (D1) | Pasa como requisito a la Parte 3 |
| 9 | 2.2 | 🧭 | Hipótesis: "features en proporción ayudan a los árboles" | Refutada por experimento |
| 10 | 2.3–2.4 | 🧭 | La regla del "peor pliegue" separa modelos que el bootstrap no distingue | Sí: llevó a la decisión declarada en D1 |
| 11 | 2.5 | 🧭 | El modelo de la regla en D1 (DT) perdía un ataque completo | Sí: D1 pasó a HGB (declarado) |
| 12 | 2.6 | 🧭 | **El umbral no deja margen** hacia ataques más suaves (D3 en prueba) | **Sí: recall 0,533 en D3 de prueba** |
| 13 | 2.7 | 🧭 | Posible fuga propia de la LSTM (máscara de ventanas ausentes) | No: se comprobó que no filtra |
| 14 | 2.7 | 🔍 | La LSTM confunde pings sostenidos con SYN lento | **Sí: 33 falsas alarmas sobre legítimos en D4 de prueba** |
| 15 | 2.7 | 🐛 | `robustez` marcaba como "indistinguibles" a modelos mejores que el ganador | No: hasta entonces todos los rivales eran peores |
| 16 | 2.x | 🐛 | Errores menores de código y de pruebas | No (lista abajo) |
| 17 | 3.1 | 🐛 | Umbral con margen: caso borde que creaba una falsa alarma | No: detectado por las pruebas antes de usarse |
| 18 | 3.3 | 🐛 | Cargar los modelos al empezar la sesión frenaba al colector | No: la sesión de prueba se descartó y se corrigió |
| 19 | 3.3 | 🔍 | Un hping3 envió solo el 16 % del tiempo | No: la validación rechazó la sesión, como debe |
| 20 | 3.4 | 🔍 | Los modelos de una vista también disparan con ataques de OTRA familia | Bloqueos más amplios de lo necesario (siempre sobre atacantes); se mide en 3.7 |
| 21 | 3.5 | 🖥️ | Dos redes Mininet a la vez: un `pingall` durante la grabación del lote de ajuste | No: se detuvo, se borró la sesión contaminada y se regrabó |
| 22 | 3.6 | 🐛 | La métrica no contaba como bloqueado un ataque que empezaba con el host ya bloqueado | No: corregido antes de decidir D4 (empataban igual) |
| 23 | 3.7 | 🐛 | KNN multihilo en el controlador: ciclos de hasta 2,3 s bajo flood | No: se detuvo el lote de evaluación, se corrigió y se regrabó desde cero |
| 24 | 3.7 | 🔍 | El MLP de D2 no detecta icmp_flood rápidos (> 1500 pps): un ataque más fuerte puntúa más bajo | **Sí: 3 de 9 ataques de D2 sin bloquear en la evaluación** |
| 25 | 3.7 | 🧭 | Mientras bloquea, el defensor queda ciego a ese ataque: no puede renovar el bloqueo a tiempo | **Sí: ~7 % de 5 SYN lentos pasó tras vencer el bloqueo** |
| 26 | 3.7 | 🖥️ | 2 sesiones de evaluación rechazadas por un salto de muestreo (2,50 y 3,14 s) | No: el generador las reintentó; no dependen del defensor |

---

## Parte 1: red y generación del dataset

### 1. 🖥️ La VM se congelaba con 6 vCPU (2026-11-16)
- **Qué pasó:** en 3 de 3 corridas de prueba la VM (VirtualBox sobre Ryzen 7
  5800X) se congeló entre 6 y 122 s. `journalctl -k` mostraba *RCU stall* y
  *Long readout interval*. Con eso casi todas las sesiones habrían salido
  `anomala`.
- **Cómo se detectó:** el vigilante de lag (después de corregir el error 2) y
  los logs del kernel.
- **Solución:** el usuario bajó la VM a **4 vCPU** y revisó la "tortuga" de
  VirtualBox (Hyper-V). Después, 3 de 3 corridas limpias (lag máximo 0,04 s) y
  0 RCU stalls. En la corrida grande, lag máximo de unos 0,14 s.
- **Lección:** en un laboratorio virtualizado, el reloj de la VM no es
  confiable si el anfitrión la desprograma. Hay que medirlo en cada sesión y
  descartar las sesiones afectadas (`anomala`).

### 2. 🐛 El vigilante de lag no veía los congelamientos (2026-11-16)
- **Qué pasó:** la primera versión medía solo cuánto se pasaba el `sleep` y no
  la vuelta completa del bucle. Un congelamiento de **64 s** pasó sin aviso.
- **Solución:** medir la vuelta completa del bucle (`nucleo/vigilante.py`).
- **Lección:** al medir un efecto, hay que medirlo donde se produce, no en un
  sustituto.

### 3. 🖥️ El colector Ryu no podía escribir los port stats (1.4)
- **Qué pasó:** el contenedor del controlador corre como uid 1000 (no root) y
  `datos/` lo crea el grabador, que corre como root en Mininet.
- **Solución:** el grabador **pre-crea** `port_stats.jsonl` y se lo cede al
  dueño de `datos/` antes de avisar al colector.

### 4. 🔍 hping3 entrega menos de lo que se le pide (1.5)
- **Qué pasó:** a 1000 pps nominales, hping3 envía ~0,7×; a 3000, ~0,52×. Igual
  en los cuatro protocolos.
- **Impacto:** la tasa nominal (`rate_pps`) **no describe** el tráfico real.
- **Solución por diseño:** se mide `pps_real` en el pcap y se reporta esa. La
  nominal es solo metadato y nunca feature.

### 5. 🖥️ `ErrorMsg 1,5` en el log del controlador (1.4)
- EPERM al conectar cada switch. Viene de antes del colector y la red funciona
  (pingall 0 % de pérdida). **No se investigó a fondo**: queda como pendiente
  menor.

---

## Parte 2: modelos

### 6. 🧭 La regla del umbral gastaba todas las falsas alarmas permitidas (2.2) — *error del asistente*
- **Qué pasó:** la primera regla era "el **menor** umbral con FPR ≤ 1 %". En D3,
  la LR detectaba el 100 % de los ataques, pero con precisión 0,575: bajaba el
  umbral hasta agotar el 1 % de falsas alarmas aunque no hiciera falta.
- **Cómo se detectó:** revisando la primera tabla de resultados (recall 1,0 con
  precisión 0,575 y 58 falsas alarmas sobre la víctima).
- **Solución:** entre los umbrales con FPR ≤ 1 %, el de **máximo recall** y, a
  igualdad, el **más alto** (`nucleo/umbral.py`). Con pruebas por fuerza bruta.
- **Pero:** esta corrección tuvo un efecto secundario que apareció al final
  (error 12).

### 7. 🔍 Los árboles no extrapolan a tasas no vistas (2.2)
- **Qué pasó:** en D3, DT y HGB sacaron PR-AUC 0,79 global, pero **0,016** en un
  pliegue. Ese pliegue tenía la sesión entrenamiento-001, que ataca a 618 pps;
  las demás atacan a 876–1689. Sin ella, el árbol corta por encima de 618 y no
  la reconoce.
- **Impacto:** se cambió la regla del ganador al **peor pliegue** (sugerencia de
  una revisión externa).
- **Lección:** los ataques **más lentos** que los del entrenamiento son el punto
  débil de varios modelos. Reaparece en el error 12.

### 8. 🔍 La víctima se parece al atacante en los floods TCP (2.2)
- **Qué pasó:** en syn/ack/synack floods, la víctima responde con paquetes de
  54–58 B a una tasa parecida a la del atacante. Mirando solo los contadores
  de su puerto se confunden. Con un tope de 1 % de falsas alarmas sobre la
  víctima, ningún modelo de D1 pasaba de 24 % de detección.
- **Decisión:** la víctima se cuenta aparte y desempata. **Requisito para la
  Parte 3:** el defensor no debe bloquearla, porque eso completaría el ataque.

### 9. 🧭 Hipótesis refutada: "features en proporción ayudan a los árboles" (2.2)
- Usar solo las 3 features de cociente mejoró el peor pliegue de los árboles en
  D1 y D4, pero **no** arregló D3 y empeoró LR, SVC y MLP (D4 SVC 0,910 →
  0,441). Causa: `ratio_tx_rx_pkts` **también depende de la tasa**. Se
  mantuvieron las 7 features.

### 10. 🧭 El "peor pliegue" separa modelos que el bootstrap no distingue (2.4)
- **Qué pasó:** con 5–6 sesiones por pliegue, diferencias de peor pliegue como
  0,858 (DT) contra 0,810 (HGB) en D1 **no** se confirman con el bootstrap
  (diferencia −0,053 [−0,144, +0,001]).
- **Se probó una variante** (empate = indistinguibles por bootstrap): mejoraba
  D1 pero elegía en D4 un árbol con un pliegue de 0,663. Se descartó.
- **Decisión del usuario:** mantener la regla para no ajustarla después de ver
  los resultados.
- **Lección:** con pocas sesiones, una regla de selección basada en un solo
  número (el peor pliegue) es frágil. Los intervalos deben acompañar siempre a
  la elección.

### 11. 🧭 El modelo de la regla en D1 perdía un ataque completo (2.5)
- **Qué pasó:** con métricas por evento, DT (el ganador de la regla) no detectaba
  un synack_flood con **4 atacantes** simultáneos (sesión 001) ni un ack_flood
  lento: 49/54 ataques. HGB detectaba 53/54 con menos falsas alarmas.
- **Decisión del usuario:** D1 pasa a HGB, **declarado** en
  `config/decisiones_modelado.yaml`, antes de mirar el lote de prueba.
- **Lección:** las métricas por ventana no bastan para elegir un detector. Las
  métricas por evento deberían haber entrado **en la regla** desde el
  principio, no solo en el análisis posterior.

### 12. 🧭 El umbral no deja margen hacia ataques más suaves (2.6) — *error del asistente*
- **Qué pasó:** en el lote de prueba, la LR de D3 tuvo PR-AUC **1,000** (ordena
  perfecto) pero recall **0,533**. La sesión prueba-001 ataca a **371 pps**,
  más lento que todo el entrenamiento (mínimo 618). La LR la puntúa 0,83–0,86,
  muy por encima de toda ventana normal (máximo 0,54), pero el umbral quedó en
  **0,888**: el borde inferior de los ataques vistos.
- **Causa:** la corrección del error 6 ("a igual recall, el umbral más alto")
  pone el umbral **pegado** al ataque más débil conocido y no deja margen. Con
  un umbral en cualquier punto entre 0,54 y 0,83 se habría detectado todo sin
  falsas alarmas.
- **Impacto:** el ataque se detectó igual, pero a los **24 s** (1 de 36
  ventanas).
- **Por qué no se corrigió:** cambiar el umbral mirando el lote de prueba
  invalidaría la evaluación final. Se reporta tal cual.
- **Lección / requisito para la Parte 3:** elegir el umbral **dentro del hueco**
  entre la ventana normal más alta y el ataque más bajo (por ejemplo, en el
  punto medio) y validarlo con datos nuevos.

### 13. 🧭 Posible fuga propia de la LSTM (2.7) — *riesgo del asistente, descartado*
- **Riesgo:** las secuencias marcan con `presente = 0` las ventanas ausentes, y
  las de **transición** (quitadas por la fusión) caen justo al empezar y
  terminar cada ataque. El plan anticipaba armar las secuencias desde los
  `maestro.csv` de cada sesión y se usaron las vistas filtradas.
- **Comprobación:** la columna `presente` sola da PR-AUC 0,016 (= azar). La
  ventana anterior falta en el 3,5 % de los positivos y en el 3,5 % de los
  negativos. Con etiquetas desplazadas la LSTM cae a 0,034. **No hay fuga.**
- **Lección:** cada tipo de modelo nuevo necesita sus **propias** pruebas de
  fuga, porque puede ver cosas que los demás no ven.

### 14. 🔍 La LSTM confunde pings sostenidos con SYN lento (2.7)
- **Qué pasó:** en validación, la LSTM fue la mejor de D4 (0,56 episodios de
  falsa alarma por hora) y se eligió (declarado). En el lote de prueba detectó
  todo, pero dio **33 falsas alarmas sobre usuarios legítimos**, 21 de ellas
  sobre **pings sostenidos** (~5 pps de ~90 B). Es el mismo patrón ("pocos
  paquetes chicos, sin parar") que aprendió para el ataque lento.
- **Por qué no se volvió a KNN:** sería elegir con el lote de prueba.
- **Requisito para la Parte 3:** comparar KNN y LSTM en D4 con sesiones
  **nuevas**.
- **Lección:** un modelo que ve el tiempo aprende patrones de **persistencia**,
  y el tráfico legítimo también puede ser persistente. El lote de prueba
  encontró algo que la validación no mostró: por eso existe.

### 15. 🐛 `robustez` marcaba mal a los "indistinguibles" (2.7) — *error del asistente*
- **Qué pasó:** la condición era "extremo inferior del intervalo de la
  diferencia ≤ 0". Así, un modelo **mejor** que el ganador (diferencia
  negativa, como la LSTM en D4) salía como "indistinguible".
- **Correcta:** el intervalo **cruza** el 0 (bajo ≤ 0 ≤ alto).
- **Impacto:** ninguno en resultados previos, porque hasta la LSTM todos los
  rivales eran peores que el ganador.

### 16. 🐛 Errores menores de código y de pruebas (Parte 2) — *del asistente*
| Dónde | Qué | Cómo se detectó |
|---|---|---|
| `nucleo/eventos.py` | La mediana de [0, 4] daba 0 por redondeo bancario | Prueba unitaria; se usó percentil con interpolación |
| `nucleo/umbral.py` (1.ª versión) | Lógica enredada para empates | Revisión propia; reescrita con una regla simple y probada |
| `modelado/artefactos.py` | Una sustitución de texto no aplicó (el docstring no coincidía) | Revisión del archivo |
| `cli.py` | Un apaño temporal (`mod_base_desc`) para la descripción de la línea base | Revisión propia; se reemplazó por un campo en `finalizar` |
| `modelado/graficos.py` | Forzar el modo sin pantalla de matplotlib impedía ver gráficos en Jupyter | Al diseñar el notebook; solo se fuerza fuera de Jupyter |
| Gráficos | Textos encimados (leyendas, "azar", anotaciones) | Revisión visual de cada PNG |
| Pruebas | 3 expectativas mal planteadas (BASE empata y gana por liviana; secuencia con hueco; mediana) | Las pruebas fallaron; el código estaba bien |
| `docker/lstm.Dockerfile` | `--index-url` de PyTorch no tenía `flit_core` | Falló la construcción; se usó `--extra-index-url` + `torch==…+cpu` |
| `modelado/catalogo.py` | Aviso de sklearn 1.x por importar `enable_hist_gradient_boosting` | Salida del contenedor lstm; solo se importa en 0.24 |
| SVC con etiquetas desplazadas | Tardaba ~1 min por corrida (datos sin estructura) | Se detuvo; las pruebas anti-fuga usan LR y RF |

---

## Parte 3: defensor en vivo

### 17. 🐛 Umbral con margen: caso borde (3.1) — *error del asistente*
- **Qué pasó:** cuando con el tope de falsas alarmas no se detecta ningún ataque,
  el umbral "pegado" queda por encima de todos los puntajes. La primera versión
  del punto medio lo bajaba hasta la mitad entre la ventana normal más alta y
  ese valor, y **creaba una falsa alarma**.
- **Cómo se detectó:** una prueba con 200 casos al azar que exige "misma matriz
  de confusión que el umbral pegado".
- **Solución:** si el umbral no captura ningún ataque, no hay hueco que
  aprovechar y queda como está.
- **Nota:** las detecciones en vivo y por lotes de la LSTM difieren en ~1e-8
  porque el cálculo por lotes guarda las secuencias en float32. No cambia
  ninguna alarma.

### 18. 🐛 Cargar los modelos al empezar la sesión frenaba al colector (3.3) — *error del asistente*
- **Qué pasó:** en la primera sesión con el defensor en vivo, todos los puertos
  tuvieron un intervalo de muestreo de **1,24 s** en lugar de 2 s, justo cuando
  el defensor arrancó (0,76 s después del inicio). La captura quedó
  `con_problemas`.
- **Causa:** el defensor importaba sklearn/numpy y cargaba los modelos al
  empezar cada sesión (~0,7 s). Ryu corre todas las apps en **un solo hilo
  cooperativo**, así que eso atrasó una respuesta del colector. El registro
  mostraba "carga 41 ms", pero medía solo la carga y no la importación.
- **Solución:** importar y cargar los modelos **una vez, al arrancar el
  controlador** (693 ms). Por sesión solo se crean detectores nuevos. La sesión
  siguiente salió con captura `ok`.
- **Lección:** en un controlador de un solo hilo, cualquier trabajo pesado
  dentro de un evento afecta a todas las apps. Hay que medir el bloqueo
  completo, no la parte que uno cree que pesa.

### 19. 🔍 Un hping3 envió solo el 16 % del tiempo (3.3)
- En una sesión de prueba (modo observar, sin bloqueos), uno de los dos
  atacantes de un icmp_flood envió 62 pps en vez de ~400 y solo el 16 % de los
  segundos, con el proceso vivo hasta el final. La validación contra el pcap de
  la Parte 1 lo detectó (`tasa_baja`, `trafico_intermitente`) y **rechazó la
  sesión**. Es el primer caso en más de 40 sesiones, y no tiene relación con el
  defensor. `pgucc generar` reintenta las sesiones rechazadas.

### 20. 🔍 Los modelos de una vista también disparan con ataques de otra familia (3.4)
- **Qué pasó:** en la primera sesión con bloqueo real, durante un icmp_flood
  (familia D2) también confirmaron **D1** (floods TCP) y **D3** (spoofing). D3
  bloqueó **todo el IP** de los atacantes durante 60 s, cuando con cortar
  udp + icmp (D2) bastaba.
- **Causa:** en la Parte 1 cada vista se armó **excluyendo** los ataques de las
  otras familias (ni positivos ni negativos). El modelo de D3 nunca vio un
  icmp_flood, así que no aprendió que "no es lo suyo": ve mucho tráfico de
  paquetes chicos que no recibe respuesta y dispara.
- **Impacto:** los bloqueos recayeron siempre sobre atacantes reales, pero son
  más amplios de lo necesario. Si un atacante también tuviera tráfico legítimo
  en otros protocolos, perdería más servicio. La evaluación (3.7) medirá
  cuántas veces pasa.
- **Lección:** un detector entrenado "uno contra normal" no se comporta bien
  ante clases que nunca vio. Alternativas para trabajo futuro: incluir las otras
  familias como negativas en cada vista o usar un modelo multiclase.

### 21. 🖥️ Dos redes Mininet a la vez (3.5) — *error del asistente*
- **Qué pasó:** se lanzó la grabación del lote de ajuste encadenada a un
  `pingall`. La comprobación de que había arrancado llegó antes de que existiera
  el log, así que pareció que no había arrancado, y se corrió **otro**
  `pingall` mientras empezaba la primera sesión. Las dos redes usan los mismos
  nombres de switches (s11…s23): la sesión en curso pudo quedar contaminada.
- **Cómo se detectó:** el vigilante del log mostró que la grabación sí había
  empezado.
- **Solución:** se detuvo el generador (Ctrl+C y, como se colgó, a la fuerza),
  se limpió Mininet (`mn -c`), se borró la carpeta del lote a medio grabar, se
  comprobó la red (pingall 0 %) y se regrabó desde cero. El log del intento
  quedó como `datos/generar-ajuste-contaminado.log`.
- **Lección:** en el contenedor de Mininet solo puede haber **una red a la
  vez**. Antes de lanzar algo que la levante, hay que comprobar que no haya otra
  corriendo (`pgrep -af "pgucc"`).

### 22. 🐛 Un ataque con el host ya bloqueado no contaba como bloqueado (3.6) — *error del asistente*
- **Qué pasó:** en el lote de ajuste, un ack_flood de h8 salió "detectado pero no
  bloqueado", con puntaje 1,00 en todas sus ventanas. h8 había atacado dos veces
  antes y tenía un bloqueo de tcp **vigente** (reincidencia: 120 s) cuando empezó
  el tercer ataque. El motor, como corresponde, no repite un bloqueo vigente. La
  métrica solo contaba bloqueos que **empezaban** dentro del ataque.
- **Solución:** un ataque también cuenta como bloqueado (`ya_bloqueado`, tiempo
  de bloqueo 0) si al empezar hay un bloqueo vigente del mismo host que corta su
  protocolo. Con prueba unitaria.
- **Impacto:** ninguno en la decisión de D4: con la métrica corregida los dos
  candidatos bloquearon 37/37 y siguieron empatados.

### 23. 🐛 KNN multihilo en el controlador: ciclos de hasta 2,3 s bajo flood (3.7) — *error del asistente*
- **Qué pasó:** la primera sesión del lote de evaluación (ya con KNN en D4) salió
  rechazada por `captura:con_problemas`: 23 saltos de muestreo de 0,36 a 4,86 s.
  En `decisiones.jsonl`, durante los ataques, **cada ciclo del defensor tardaba
  entre 0,2 y 2,3 s** (en el ajuste, con la LSTM, 2,5 ms de mediana).
- **Causa:** KNN venía del catálogo con `n_jobs=-1`: cada predicción se
  reparte en varios hilos. Sin carga eso cuesta 3,5 ms en lugar de 0,8 ms, pero
  con la CPU saturada por los floods los hilos compiten y el ciclo tarda
  segundos. Como Ryu es de **un solo hilo**, eso atrasa también al colector. Lo
  mismo puede pasar con OpenMP en HGB.
- **Por qué no apareció antes:** en el ajuste y en las pruebas de 3.3–3.4, D4
  usaba la LSTM (numpy, un hilo). KNN entró en D4 recién en el 3.6.
- **Solución:** los detectores fuerzan `n_jobs = 1` al cargar
  (`defensa/detectores.un_hilo`) y el controller corre con
  `OMP_NUM_THREADS=1` y `OPENBLAS_NUM_THREADS=1`. En una sesión de prueba con 5
  atacantes haciendo flood: **5 ms como máximo por ciclo**.
- **Datos:** el lote de evaluación interrumpido (1 sesión rechazada y 1 a medio
  grabar) se apartó en `datos/lotes-descartados/evaluacion-knn-multihilo/` y se
  regrabó desde cero. De esas sesiones solo se miraron los tiempos de muestreo
  y de ciclo, no el rendimiento del defensor.
- **Además:** al diagnosticar se analizó por error otra sesión
  (`ls | tail -1` ordena alfabéticamente, no por fecha), y eso pareció mostrar
  que el arreglo no había funcionado. Al repetir con la ruta correcta quedó un
  solo salto de 2,502 s (2 ms sobre el límite), dentro de la variación normal:
  en la Parte 1, sin defensor, hubo saltos de hasta 2,476 s.
- **Lección:** en un controlador de un hilo, la inferencia tiene que ser de un
  hilo. Y cada cambio de modelo en el defensor necesita una prueba bajo carga
  real antes de grabar datos que cuentan.

### 24. 🔍 El MLP de D2 no detecta icmp_flood rápidos (3.7)
- **Qué pasó:** en la evaluación del defensor, 3 de 9 ataques de D2 se detectaron
  en su primera ventana pero nunca se bloquearon. Los tres eran icmp_flood de
  ~1720 pps. El MLP los puntuó entre 0,41 y 0,60, por debajo del umbral (0,677),
  y llegaron completos a la víctima (~53 000 paquetes cada uno). Son casi todo el
  10,9 % del ataque que llegó en el lote.
- **No es extrapolación:** el entrenamiento tenía icmp_flood de hasta 1766 pps,
  con features casi idénticas. Pero esas ventanas eran de **una sola sesión**.
  El modelo final de D2 las puntúa igual de bajo **sobre sus propios datos de
  entrenamiento**: < 1000 pps → 0,92 de mediana (100 % sobre el umbral);
  1000–1500 → 0,70 (82 %); > 1500 → 0,49 (0 %). Un ataque **más fuerte puntúa
  más bajo**.
- **Por qué no se vio antes:** el MLP no admite pesos de clase en sklearn 0.24 y
  esa zona tenía muy pocos datos. En la Parte 2, esa sesión pesaba poco en un
  pliegue, y la prueba no tenía icmp tan rápidos.
- **Lección / trabajo futuro:** un detector de floods debería ser **monótono**
  en la tasa: más paquetes nunca deberían bajar el puntaje. Opciones: modelos con
  restricciones monótonas, una regla de seguridad por tasa (por ejemplo, más de
  N pps de paquetes de 42 B) o más sesiones con ataques rápidos. Las métricas
  globales (PR-AUC 0,99) escondían el agujero, y solo un análisis por tasa lo
  muestra.

### 25. 🧭 Mientras bloquea, el defensor queda ciego a ese ataque (3.7)
- **Qué pasó:** en 5 SYN lentos de 72–74 s, el bloqueo de D4 (60 s) venció antes
  de que terminara el ataque, y entre 6 y 8 % de los paquetes llegaron a la
  víctima después. El motor estaba diseñado para renovar el bloqueo al vencer
  "si la alarma sigue", pero la alarma **no seguía**.
- **Causa:** durante el bloqueo, el atacante sigue enviando (40 pps), pero ya no
  **recibe** respuestas (pasa de 40 a 1 pps recibidos), porque sus SYN no llegan
  y la víctima no contesta. KNN se entrenó con ataques sin bloquear, donde
  siempre hay respuesta: con el bloqueo puesto puntúa 0. Al vencer, D4 necesita
  4 ventanas nuevas (8 s) y el ataque pasa.
- **Lección / trabajo futuro:** **el bloqueo cambia lo que el detector ve.** La
  renovación debería decidirse con señales que el bloqueo no altera (por
  ejemplo, solo lo que el host **envía**, `rx_pps`, que el switch sigue contando
  antes de descartar), o entrenar con sesiones que ya tengan bloqueos. Otra
  opción simple: al vencer, renovar si la tasa de envío del host sigue igual que
  cuando se bloqueó.

### 26. 🖥️ 2 sesiones de evaluación rechazadas por saltos de muestreo (3.7)
- evaluacion-005 (salto de 2,501 s, 1 ms sobre el límite) y evaluacion-006
  (3,14 s, justo al arrancar varios hping3 a la vez). El defensor tardó como
  máximo 4,8 ms por ciclo, y los saltos no coinciden con la instalación ni el
  vencimiento de reglas. En la Parte 1, sin defensor, hubo saltos de hasta
  2,476 s. El generador las reintentó y las dos salieron válidas al segundo
  intento (12 sesiones grabadas para 10 válidas).

---

## Lecciones generales para la tesis

1. **Separar por sesión cambió todo.** El proyecto anterior mezclaba filas de
   una misma sesión entre entrenamiento y prueba. Aquí, una prueba con datos
   sintéticos muestra que un modelo que solo "reconoce la sesión" no aprende
   nada.
2. **Decidir antes de mirar.** Las dos decisiones declaradas (D1 y D4) se
   tomaron con validación y quedaron escritas con fecha y motivo antes de usar
   el lote de prueba. Los resultados malos de prueba (errores 12 y 14) **no** se
   corrigieron mirando la prueba.
3. **El lote de prueba sirvió:** encontró dos problemas (12 y 14) que la
   validación no mostró.
4. **Los ataques lentos** son el punto débil recurrente (errores 7 y 12): hay
   que incluirlos en la generación.
5. **Medir por evento**, no solo por ventana (error 11).
6. **Medir en vivo encuentra lo que la evaluación offline no ve** (errores 18,
   23 y 25): el costo de cómputo dentro de un controlador de un hilo, y que la
   acción del defensor cambia los datos que mira.
7. **Las métricas globales esconden agujeros por zonas** (error 24): un PR-AUC de
   0,99 convivía con un 0 % de detección en los floods más rápidos.
