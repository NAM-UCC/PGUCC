"""Datos de prueba compartidos (sin YAML: dicts en código)."""

import copy

EXPERIMENTO = {
    "duracion_s": 300, "calentamiento_s": 15, "margen_final_s": 5,
    "prob_sin_ataque": 0.1, "ataques_por_sesion": [2, 3], "ataque_dur_s": [30, 75],
    "separacion_min_s": 5,
    "tipos_ataque": ["syn_flood", "ack_flood", "synack_flood", "udp_flood", "icmp_flood",
                     "syn_flood_spoofed", "syn_low_rate"],
    "tasa_pps": [200, 3000], "tasa_baja_pps": [10, 50],
    "legitimo": {
        "tipos": ["http", "iperf_tcp", "iperf_udp", "ping"],
        "iperf_mbps": [1, 10], "http_intervalo_s": [0.2, 2.0], "ping_intervalo_s": [0.2, 1.0],
        "intermitente": {"encendido_s": [20, 90], "apagado_s": [5, 40]},
        "flash_crowd": {"prob_por_sesion": 0.5, "clientes": [3, 5], "dur_s": [10, 25],
                        "intervalo_s": [0.05, 0.2]},
    },
    "lotes": {
        "entrenamiento": {"rol": "entrenamiento", "semilla": 101, "n_sesiones": 28,
                          "min_sesiones_por_tipo": 8},
        "prueba": {"rol": "prueba", "semilla": 202, "n_sesiones": 10,
                   "min_sesiones_por_tipo": 3},
    },
}


def experimento_dict(**cambios):
    d = copy.deepcopy(EXPERIMENTO)
    d.update(cambios)
    return d
