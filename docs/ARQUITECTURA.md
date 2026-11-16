# Arquitectura

Puertos y adaptadores, en versión ligera, con principios SOLID. Un solo paquete
Python, `pgucc`, que corre en los dos contenedores.

```
cli.py ──► composicion.py ──► casos/ ──► nucleo/
                 │                ▲
                 └──► adaptadores/┘   (implementan puertos.py)
ryu_apps/ ──► nucleo/, adaptadores/
```

## Reglas

1. **`nucleo/` no importa nada de fuera de la biblioteca estándar** (ni yaml,
   ni mininet, ni ryu) y es compatible con Python 3.8. Se prueba en el host en
   milisegundos.
2. **`casos/` solo conoce `nucleo/` y `puertos.py`.** Recibe sus dependencias
   por parámetro, así que en las pruebas se le pasan dobles falsos.
3. **Solo `composicion.py` crea adaptadores concretos.** Si mañana el colector
   cambia, se cambia una línea allí.
4. **`puertos.py` define interfaces pequeñas** (`Protocol`). Un caso de uso
   que solo lee pcap no depende de `Red`.
5. **El código se monta en los contenedores, no se copia**: `./` va en
   `/opt/pgucc` en solo lectura y solo `datos/` se escribe.

## Dónde corre cada cosa

| Contenedor | Python | Corre |
|---|---|---|
| `controller` (Alpine, Ryu 4.34) | 3.8 | `ryu_apps.reenvio` (+ colector desde 1.4) y FlowManager |
| `mininet` (Ubuntu 22.04) | 3.10 | `pgucc` CLI: red, generador, tcpdump, maestro, validación, fusión |

## Mapa actual

| Módulo | Capa | Qué hace |
|---|---|---|
| `nucleo/topologia.py` | núcleo | Modelo validado de la red y fábrica spine-leaf |
| `nucleo/experimento.py` | núcleo | `config/experimento.yaml` validado (lotes, tráfico legítimo, flash crowd) |
| `nucleo/catalogo.py` | núcleo | Tipo de tráfico → comando (texto) |
| `nucleo/plan.py` | núcleo | Planes por lote: cobertura garantizada, ataques sin solape, legítimo intermitente |
| `nucleo/huella.py` | núcleo | Huella del plan; duplicados y lotes disjuntos |
| `nucleo/etiquetas.py` | núcleo | Máquina de estados de etiquetas (escribe por callback) |
| `nucleo/ventanas.py` | núcleo | Contadores + etiquetas → filas del maestro |
| `nucleo/features.py` | núcleo | Las 7 features (implementación única) |
| `nucleo/vistas.py` | núcleo | D1–D4 |
| `nucleo/vigilante.py` | núcleo | Lag de la VM → sesión `anomala` |
| `puertos.py` | puertos | `Red`, `Lanzador`/`Proceso`, `Reloj`, `Grabador`, `AlmacenSesion` |
| `adaptadores/yaml_archivo.py` | adaptador | YAML ↔ `Topologia` / `Experimento` |
| `adaptadores/mininet_red.py` | adaptador | `Red` sobre Mininet/OVS |
| `adaptadores/lanzador_mininet.py` | adaptador | `Lanzador`: `exec timeout … >/dev/null` en cada host |
| `adaptadores/sistema.py` | adaptador | `RelojSistema`, `AlmacenArchivos` (escritura atómica, dueño = usuario) |
| `adaptadores/grabador_nulo.py` | adaptador | `Grabador` que no graba |
| `casos/sesion.py` | caso de uso | Ejecutar una sesión: calendario, vigilancia de procesos, etiquetas en vivo, cierre seguro |
| `ryu_apps/reenvio.py` | app Ryu | Reenvío spine-leaf (del lab original) |
| `composicion.py` | raíz | Arma `RedMininet` desde el entorno |
| `cli.py` | entrada | `pgucc red`, `planear`, `sesion`, `topologia generar` |

`tests/unit/test_arquitectura.py` hace cumplir las reglas 1 y 2 leyendo los imports.
