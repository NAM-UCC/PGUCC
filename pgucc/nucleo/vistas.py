"""
Vistas D1–D4: un dataset por modelo. Las familias salen del catálogo (campo
'vista'), así que un ataque nuevo entra solo en su vista.

Sobre una fila útil del maestro:
- positivo (1): el host atacaba con un tipo de ESTA vista;
- negativo (0): el host no atacaba (legítimo, idle, víctima, atacante en reposo);
- fuera (None): atacaba con un tipo de OTRA vista (no es "normal").
Acepta valores como texto (CSV) o números.
"""

from pgucc.nucleo import catalogo

NOMBRES = dict(catalogo.VISTAS)


def tipos_de(vista):
    return sorted(t for t, info in catalogo.ATAQUES.items() if info["vista"] == vista)


def archivo(vista):
    return "{}_{}.csv".format(vista, NOMBRES[vista])


def clasificar(fila, vista):
    if int(fila["label_ataque"]) != 1:
        return 0
    return 1 if fila["attack_type"] in tipos_de(vista) else None


def util(fila, excluir_transiciones=True):
    """Nunca con huecos de muestreo; las de transición se excluyen por defecto."""
    if int(fila.get("muestreo_ok", 1)) != 1:
        return False
    return not (excluir_transiciones and int(fila["transition"]) == 1)
