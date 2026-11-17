# Parte 1: la red y la generación automática de la base de datos

> Estado: **terminada** (2026-11-17). Incrementos 1.1–1.6 hechos y corrida grande hecha: `dataset-v1` (28 + 10 sesiones, todas válidas al primer intento, D1–D4 aptas en ambos lotes; ver `datos/datasets/dataset-v1/resumen.json`).

## 1. Qué entrega la Parte 1

Con un solo comando, y todo dentro de Docker:

```
docker compose up -d                 # red: controlador Ryu + Mininet spine-leaf, 12 hosts
docker compose exec mininet pgucc generar config/experimento.yaml
```

el sistema genera dos **lotes** de sesiones (entrenamiento y prueba final). Cada sesión
queda grabada, etiquetada y validada. Al final se fusionan en un dataset con el
maestro y las vistas D1–D4.

**La base de datos no cambia de forma**: ventanas de 2 s por puerto de borde, las
mismas 7 features (`rx_pps`, `tx_pps`, `rx_Bps`, `tx_Bps`, `rx/tx_bytes_por_pkt`,
`ratio_tx_rx_pkts`), etiqueta copiada del generador y las mismas vistas D1–D4.
Lo nuevo es lo que la hace más defendible:

| Mejora | Qué resuelve |
|---|---|
| **Solo modo automático en el dataset** | No hay guiones repetidos (las "gemelas" de Test#1). Las sesiones de escenario o con defensa llevan `origen` y la fusión las rechaza |
| **Huella del plan** | `huella` = sha256 del plan sin hora ni id. La fusión rechaza duplicados, por ejemplo cuando se relanza una semilla |
| **Lote de prueba final** | Sesiones con otra semilla que no se tocan al elegir el modelo. Se verifica que no compartan huella con el lote de entrenamiento |
| **Tasa real medida** | `pps_real` por evento de ataque, contada en el pcap. Es metadato junto a `rate_pps` y nunca feature |
| **Validación contra pcap** | Si un intervalo etiquetado como ataque no tiene en el pcap el tráfico de ese tipo, se **rechaza la sesión entera**. Nunca se corrigen etiquetas |
| **Vigilante de la VM** | Si el proceso del generador se despierta tarde (más de 3 s de lag), la sesión queda `anomala` y se rechaza. Esto ataca los congelamientos de VirtualBox (sesión 42-008) |

## 2. Arquitectura: puertos y adaptadores + SOLID

Un solo paquete Python, `pgucc`, que corre en los dos contenedores. Las dependencias
**siempre apuntan hacia adentro**:

```
cli/  ──►  composicion.py  ──►  casos/  ──►  nucleo/
                   │                ▲
                   └──► adaptadores/ ┘ (implementan puertos.py)
```

| Capa | Contiene | Puede importar | Se prueba |
|---|---|---|---|
| `nucleo/` | Reglas del experimento: topología, plan, catálogo de comandos (solo texto), etiquetas, huella, ventanas, features, vistas, reglas de validación | Solo la biblioteca estándar | En el host, sin Docker y en milisegundos |
| `puertos.py` | Interfaces `Protocol`: `Red`, `Grabador`, `SenalColector`, `LectorPcap`, `Almacen`, `Reloj` | `nucleo` | No aplica |
| `casos/` | Orquestación: `ejecutar_sesion`, `generar_lote`, `construir_maestro`, `validar_sesion`, `fusionar` | `nucleo`, `puertos` | Con dobles falsos de los puertos |
| `adaptadores/` | Mininet, tcpdump, lector pcap (dpkt), sistema de archivos, reloj real | Lo que necesite (mininet, dpkt…) | Pruebas de integración en Docker |
| `ryu_apps/` | Reenvío (`dc_switch_1` + `base_switch`, traídos del lab) y **colector de port stats** | ryu, `nucleo` | En Docker |
| `composicion.py` | El único lugar que decide qué adaptador concreto se usa | Todo | No aplica |
| `cli/` | `pgucc red`, `generar`, `maestro`, `validar`, `fusionar`, `lotes` | `composicion` | Pruebas de humo |

Cómo se cumple SOLID:
- **S**: cada módulo tiene un solo motivo para cambiar. Por ejemplo, `ventanas.py` no sabe de dónde salen los contadores.
- **O**: agregar un ataque es agregar una entrada al catálogo y una regla de validación, sin tocar el ejecutor.
- **L**: cualquier `Grabador` (real o nulo) es intercambiable en `ejecutar_sesion`.
- **I**: los puertos son pequeños. Quien solo lee pcap no depende de `Red`.
- **D**: `casos/` recibe los puertos por parámetro y solo `composicion.py` crea los concretos.

**Restricción técnica:** el controlador (Alpine, Python **3.8**) y Mininet (Python **3.10**)
comparten `nucleo/`. Por eso todo el código compartido se escribe compatible con 3.8:
nada de `match`, ni `X | Y` en tipos, ni `list[int]` en tiempo de ejecución.

## 3. Estructura de carpetas

```
PGUCC/
  pgucc/
    nucleo/       topologia.py plan.py catalogo.py etiquetas.py huella.py
                  ventanas.py features.py vistas.py validacion.py modelos.py
    puertos.py
    casos/        sesion.py lote.py maestro.py validar.py fusion.py
    adaptadores/  mininet_red.py tcpdump.py senal_archivo.py pcap_dpkt.py
                  almacen_fs.py reloj.py
    ryu_apps/     base_switch.py reenvio.py colector.py
    composicion.py
    cli.py
  red/topologia_12.yaml
  config/experimento.yaml
  docker/         mininet.Dockerfile controller.Dockerfile ENTRYPOINT.sh
  docker-compose.yml
  tests/          unit/ (puras, host)   integracion/ (Docker)
  docs/           ARQUITECTURA.md CONTRATO_DATOS.md PLAN_PARTE1.md
  datos/          (fuera de git) lotes/<lote>/sesiones/<id>/, datasets/<nombre>/
  lab             script de atajos (la VM no trae make): up, down, pingall, test…
```

## 4. Carpeta de una sesión y lotes

```
datos/lotes/<lote>/lote.json                  semilla, rol (entrenamiento|prueba), config_sha256, huellas
datos/lotes/<lote>/sesiones/<id>/
  plan.json  etiquetas.jsonl  sesion.json      generador
  port_stats.jsonl                            colector Ryu
  pcap/<iface>.pcap  captura.json             tcpdump
  maestro.csv                                 construir_maestro
  validacion.json                             validar (ok | rechazada + motivos, pps_real por evento)
```

`sesion.json` agrega `origen` (`automatico | escenario`), `defensa_activa`, `huella`,
`lote` y `lag_max_s` (del vigilante). La fusión **solo acepta** sesiones que cumplan
estado `completa`, origen `automatico`, sin defensa, validación `ok` y huella sin repetir.

## 5. Colector Ryu (decisión del usuario: app Ryu, no ovs-ofctl)

- `ryu_apps/colector.py` corre junto al reenvío: `ryu-manager reenvio.py colector.py`.
- Cada 2 s envía `OFPPortStatsRequest` a los leaf. Cuando existe `datos/sesion_activa.json`,
  escribe cada respuesta en `<dir>/port_stats.jsonl` con `ts = time.time()`.
- Es la misma petición que hará el defensor en la Parte 3, así que las features se miden
  igual al entrenar y al defender.
- `Grabador.iniciar()` crea la señal y **espera a ver la primera muestra** (como máximo 5 s).
  Si no llega, lanza `RuntimeError` y la sesión no arranca.

## 6. Incrementos (cada uno termina probado y con commit)

| # | Incremento | Criterio de terminado |
|---|---|---|
| 1.1 | Esqueleto, imágenes y red: compose, Dockerfiles, topología de 12 hosts, reenvío Ryu, `pgucc red --pingall` | `./lab up && ./lab pingall` da **132/132** (0 % pérdida). `./lab down` deja todo limpio |
| 1.2 | Núcleo puro: topología, plan, catálogo, etiquetas, huella, ventanas, features y vistas, traídos de proyecto-grado y reordenados | Pruebas unitarias en verde en el host **y** dentro de los dos contenedores (3.8 y 3.10). Mismos comandos que proyecto-grado para la misma semilla |
| 1.3 | Sesión en vivo sin captura (`GrabadorNulo`) + vigilante de lag | Sesión de 120 s completa. Si se mata un hping3 a mano, aparece `proceso_murio` en menos de 1 s. Lag registrado |
| 1.4 | Captura: tcpdump en los 12 bordes + colector Ryu | `port_stats.jsonl` cada 2 ± 0,5 s en las 12 interfaces. Los contadores coinciden con `ovs-ofctl dump-ports` (control cruzado) |
| 1.5 | Maestro, validación contra pcap y tasa real | Sesión buena: `ok`. Sesión saboteada (etiqueta un ataque cuyo proceso no manda nada): **rechazada**. `pps_real` coherente con el pcap |
| 1.6 | Lotes y fusión: `generar` produce entrenamiento y prueba, `fusionar` arma D1–D4 | Corrida corta (por ejemplo 4 + 2 sesiones) sin intervención. Sin huellas compartidas. `resumen.json` con conteos por vista y lote |

Al cerrar 1.6 queda la Parte 1 lista. La corrida grande para el dataset real se lanza
después, con los números de la sección 7.

## 7. De dónde sale cada columna (linaje del dato)

Hay tres fuentes crudas que se graban durante la sesión. Todo lo demás lo calcula código
Python **después** de la sesión, a partir de ellas.

| Fuente cruda | Quién la escribe | Qué contiene | Para qué sirve |
|---|---|---|---|
| `etiquetas.jsonl` | Generador (desde sus propios procesos) | Cambios de estado por host: rol, ataque, tipo, `rate_pps`, pid, motivo | **La verdad**: de aquí salen todas las etiquetas |
| `port_stats.jsonl` | Colector Ryu (OpenFlow) | Contadores acumulados rx/tx de paquetes y bytes por puerto, con `ts` | **Las features** |
| `pcap/<iface>.pcap` | tcpdump | Cabeceras de cada paquete en cada borde | **Control**: validación y `pps_real`. Nunca son features |

| Columna del maestro | Origen | Cálculo |
|---|---|---|
| `session_id`, `host`, `dpid`, `port`, `iface` | `sesion.json` + topología | Se copia |
| `win_inicio`, `win_fin` | `nucleo/ventanas.py` | Cortes de 2 s desde el inicio de la sesión |
| `d_rx_pkts`, `d_rx_bytes`, `d_tx_pkts`, `d_tx_bytes` | `port_stats.jsonl` | Contador interpolado al final menos al inicio de la ventana |
| `muestreo_ok` | `port_stats.jsonl` | 0 si el hueco entre muestras supera 3 s |
| 7 features (`rx_pps` … `ratio_tx_rx_pkts`) | Deltas | `nucleo/features.py`, la implementación única que también usará el defensor |
| `label_ataque`, `label_victim`, `role`, `attack_type`, `traffic_type` | `etiquetas.jsonl` | Estado del host en la ventana: 1 si hay cualquier solape |
| `transition` | `etiquetas.jsonl` | 1 si la etiqueta cambia dentro de la ventana |
| Etiqueta de cada vista D1–D4 | `attack_type` + `nucleo/vistas.py` | Positivo si es de la familia de la vista; negativo si `label_ataque` = 0; las demás familias quedan fuera |
| `validacion.json`, `pps_real` (por sesión y evento) | pcap + etiquetas | `nucleo/validacion.py`; no son columnas del maestro |

## 8. Tamaño de los lotes (propuesta, se confirma antes de la corrida grande)

Criterio: cada tipo de ataque debe aparecer en **suficientes sesiones distintas** para que
el LOGO sea creíble, y el lote de prueba debe tener todos los tipos.

- Sesiones de 300 s, con 2–3 ataques cada una, tipos sorteados balanceados.
- **Entrenamiento:** unas 28 sesiones. Cada tipo aparece en al menos 8 sesiones distintas.
- **Prueba final:** unas 10 sesiones. Cada tipo aparece en al menos 3.
- Costo estimado: unas 3,5 h de VM. Se puede correr de noche y en tandas que se pueden
  reanudar (si se corta, sigue desde la sesión que falta).
- Volumen: unas 38 sesiones × 150 ventanas × 12 hosts ≈ 68.000 filas.

## Fuera de la Parte 1 (decidido 2026-11-16)

- Modo escenario ("a la carta"): pasa a la Parte 3, para la demo del defensor.
- Monitoreo con Grafana/Prometheus: queda para más adelante.

## 9. De dónde sale cada pieza

| Pieza | Fuente |
|---|---|
| Topología, `mn_spineleaf_topo`, reenvío Ryu, Dockerfiles | `proyecto-grado/red`, `controlador`, `docker` (originalmente de martimy / SDN_Topologia) |
| Plan, catálogo, etiquetas, ejecutor | `proyecto-grado/generador` (60+ pruebas, se portan junto con sus pruebas) |
| Ventanas, interpolación, features | `proyecto-grado/captura/dataset.py`, `features.py` |
| Fusión y vistas | `proyecto-grado/fusion` |
| Lecciones (lo que no se repite) | `sdn-ddos-defense-lab/OBJETIVO.md` y `analysis/fase0` (auditoría) |
