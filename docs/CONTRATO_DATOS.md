# Contrato de datos

> Fuente única de verdad sobre los archivos que se pasan las piezas. Si algo
> cambia, se cambia aquí primero. Viene de proyecto-grado
> (`CONTRATO_GENERADOR_CAPTURA.md`, aprobado 2026-10-29) con los cambios de PGUCC.

**Regla de oro:** la etiqueta la decide solo el generador, a partir de sus
propios procesos (`nucleo/etiquetas.py`). Nadie la calcula desde el tráfico.
El pcap solo sirve para **rechazar** sesiones, nunca para corregir etiquetas.

## Carpetas

```
datos/lotes/<lote>/sesiones/<session_id>/
  plan.json          generador   lo que se pensaba hacer (+ huella)
  etiquetas.jsonl    generador   lo que pasó de verdad (cambios de estado)
  sesion.json        generador   metadatos y estado final
  port_stats.jsonl   colector    contadores OpenFlow crudos
  pcap/<iface>.pcap  tcpdump     un pcap por puerto de borde (snaplen 96)
  pcap/<iface>.log   tcpdump     su stderr: "listening on" y las cifras finales
  captura.json       grabador    estado de la grabación
  maestro.csv        maestro     una fila por (ventana de 2 s, puerto de borde)
  validacion.json    validar     ok | rechazada + motivos + pps_real por evento
```

`session_id` = `<plan_id>-<AAAAMMDD-HHMMSS>`, p. ej. `entrenamiento-007-20261117-021500`.

## `plan.json` (`nucleo/plan.py`)

`plan_id`, `lote`, `idx`, `semilla_sesion`, `duracion_s`, `calentamiento_s`,
`sin_ataque`, `roles` {host: victim|attacker|legit|idle}, `servidores`
[{host, servidor, puerto, cmd}], `eventos` [{evento_id, kind
(attack|normal|flash_crowd), sources, targets, inicio_s, fin_s, cmd,
attack_type, traffic_type, rate_pps, puerto, params}] y `huella`.

- `huella` = sha256 del plan sin `plan_id`, `lote`, `idx`, `semilla_sesion`
  (`nucleo/huella.py`).
- Los ataques no se solapan; cada tipo aparece en ≥ `min_sesiones_por_tipo`
  sesiones de su lote.

## `etiquetas.jsonl` (`nucleo/etiquetas.py`)

Una línea por **cambio de estado** de un host. Estado en t = última línea con
`ts <= t`. Hay una línea inicial y una final por host.

| Campo | Valores |
|---|---|
| `ts` | `time.time()` del cambio real |
| `host` | `h1` … `h12` |
| `role` | `attacker` > `victim` > `legit` > rol base |
| `label_ataque`, `label_victim` | 0/1 |
| `attack_type` | tipo del catálogo, o null (la víctima lleva null) |
| `traffic_type` | `http`, `iperf_tcp`, `iperf_udp`, `ping`, `flash_crowd`, o null |
| `rate_pps` | tasa nominal; **metadato, nunca feature** |
| `pid`, `evento_id` | proceso y evento responsables |
| `motivo` | `inicio_sesion`, `inicio_programado`, `fin_programado`, `proceso_murio`, `fallo_arranque`, `fin_sesion` |

## `sesion.json`

`session_id`, `plan_id`, `lote`, `huella`, `origen` (`automatico` |
`escenario`), `defensa_activa`, `experimento_sha256`, `inicio_ts`, `fin_ts`,
`estado` (`completa` | `interrumpida` | `fallida` | `anomala`), `lag_max_s`,
`hosts` {host: {ip, mac, dpid, port, iface}}.

## Señal al colector: `datos/sesion_activa.json` (`nucleo/captura.py`)

`{session_id, carpeta, inicio_ts, expira_ts}`. `carpeta` es relativa a `datos/`
(cada contenedor la monta en otro sitio). La escribe el grabador (atómica) y la
borra al terminar; si caduca (`expira_ts` = inicio + duración + 120 s) el
colector deja de escribir aunque nadie la borre. El grabador crea
`port_stats.jsonl` antes de la señal y lo cede al dueño de `datos/`, porque el
colector corre sin root (uid 1000).

## `port_stats.jsonl` (`ryu_apps/colector.py`)

Una línea por puerto de borde cada 2 s (`OFPPortStatsRequest` a los leaf):
`ts` (`time.time()` al recibir la respuesta), `dpid`, `port`, `host`, `iface`
y los contadores ACUMULADOS `rx_pkts, rx_bytes, tx_pkts, tx_bytes, rx_drop,
tx_drop, rx_errs, tx_errs`.

## `captura.json` (`adaptadores/grabador_compuesto.py`)

`session_id`, `estado` (`ok` | `con_problemas`), `inicio_ts`, `fin_ts`,
`errores` (si los hay) y:
- `port_stats`: `ok`, `lineas` y, por iface, `muestras`, `dt_min/medio/max`,
  `fuera_de_rango` (intervalos fuera de 2 ± 0,5 s), `retrocesos` (contadores que bajan).
- `pcap`: `ok`, `descartados_kernel` (total) y, por iface, `capturados`,
  `recibidos_filtro`, `descartados_kernel`, `bytes_pcap`.

## `maestro.csv` (`nucleo/ventanas.py`)

`session_id, host, dpid, port, iface, win_inicio, win_fin, d_rx_pkts,
d_rx_bytes, d_tx_pkts, d_tx_bytes`, las 7 features de `nucleo/features.py`
(`rx_pps, tx_pps, rx_Bps, tx_Bps, rx_bytes_por_pkt, tx_bytes_por_pkt,
ratio_tx_rx_pkts`) y `label_ataque, label_victim, role, attack_type,
traffic_type, transition, muestreo_ok`.

- rx del puerto del switch = lo que **envía** el host.
- Ventana de 2 s; `label_*` = 1 si hay cualquier solape; `transition` = 1 si
  cambia dentro; `muestreo_ok` = 0 si el hueco entre muestras pasa de 3 s.

Lo construye `pgucc procesar` (solo, al final de cada sesión con captura).
Ventanas en `[inicio_ts, inicio_ts + duracion_s)`: el cierre no entra.

## `validacion.json` (`nucleo/validacion.py`)

El pcap **solo rechaza**. Se mira lo que ENVÍA cada atacante (MAC de origen),
en el pcap de su borde:

| Regla | Motivo de rechazo |
|---|---|
| Sesión `completa` y captura `ok` | `estado_sesion:<x>`, `sin_captura`, `captura:<x>` |
| Cada intervalo de ataque (≥ 1 s) tiene paquetes de su firma hacia su víctima | `<evento>:<host>:sin_trafico` |
| `pps_real` ≥ 0,3 × `rate_pps` | `…:tasa_baja` |
| Hay tráfico en ≥ 90 % de los segundos del intervalo | `…:trafico_intermitente` |
| syn_flood_spoofed: ≥ 90 % con IP de origen ajena | `…:no_spoofed` |
| Fuera de sus intervalos (−0,5 s / +1 s) el atacante manda ≤ 10 paquetes de ataque | `trafico_sin_etiqueta:<host>:<n>` |
| Existe el pcap de cada atacante | `faltan_pcap:…` |

Firmas: syn_* = TCP SYN a :80; ack_flood = ACK puro a :80; synack_flood =
SYN+ACK a :80; udp_flood = UDP a :80; icmp_flood = ICMP echo request.

Campos: `session_id`, `estado` (`ok` | `rechazada`), `motivos`, `eventos`
[por (evento, host): `inicio`, `fin`, `motivo_fin`, `dur_s`, `rate_pps`,
`n_pkts`, `pps_real`, `ratio_real_nominal`, `cobertura`, `frac_spoofed`,
`medido`, `problemas`, `ok`], `pps_real_por_evento`, `residuo_por_host`, `umbrales`.

Medido el 2026-11-16: hping3 entrega ~0,7× la nominal a 1000 pps y ~0,52× a
3000 pps (los 4 protocolos igual). Por eso `rate_pps` no describe el tráfico
y `pps_real` es el dato a reportar (siempre metadato, nunca feature).

## Vistas (`nucleo/vistas.py`)

| Vista | Positivos |
|---|---|
| D1 `tcp_flood` | syn_flood, ack_flood, synack_flood |
| D2 `volumetrico` | udp_flood, icmp_flood |
| D3 `spoofing` | syn_flood_spoofed |
| D4 `baja_tasa` | syn_low_rate |

Negativo = `label_ataque` 0. Atacante de otra familia = fuera de la vista.

## `lote.json` (`casos/lote.py`)

Reflejo del disco, reescrito tras cada sesión: `lote`, `rol`, `semilla`,
`experimento_sha256`, `n_planes`, `hechos`, `actualizado` y `sesiones`
[{`plan_id`, `huella`, `hecho`, `intentos` [{session_id, estado, validacion,
lag_max_s}]}]. Un plan está hecho si tiene una sesión `ok`, `automatico` y del
mismo experimento; `pgucc generar` los salta (reanudable) y reintenta los malos
(`--reintentos`, 1 por defecto). Se para si quedan < 2 GB libres.

## Qué acepta la fusión (`nucleo/fusion.py`)

`estado` completa, `origen` automatico, `defensa_activa` false, validación
`ok`, mismo `experimento_sha256`, huella no repetida dentro del lote (entra la
primera) y ninguna huella compartida entre lotes (si pasa, la fusión aborta).

## Dataset: `datos/datasets/<nombre>/` (`casos/fusion.py`)

- `maestro.csv` y `D1_tcp_flood.csv`, `D2_volumetrico.csv`, `D3_spoofing.csv`,
  `D4_baja_tasa.csv`. Columnas: `lote, session_id, host, dpid, port,
  win_inicio, win_fin, t_rel`, las 7 features (recalculadas con
  `features.desde_fila`), `label` (solo vistas) y la verdad (`label_ataque,
  label_victim, role, attack_type, traffic_type, transition`).
- Solo filas útiles: sin huecos de muestreo y sin transiciones.
- La columna `lote` separa entrenamiento de prueba final; el lote de prueba no
  se toca al elegir el modelo.
- `resumen.json`: sesiones aceptadas y rechazadas (con motivo), aceptadas por
  lote, filas descartadas y `conteos[vista][lote]` = filas, positivos,
  negativos, positivos por tipo, sesiones con positivos y `apta` (≥ 2 sesiones
  con positivos en entrenamiento, ≥ 1 en prueba).
