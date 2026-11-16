"""
Lector de pcap (adaptador `LectorPcap`, contenedor mininet). dpkt solo separa
los registros del archivo; las cabeceras las decodifica el núcleo
(`nucleo.validacion.decodificar`), que se prueba sin dpkt.
"""

import dpkt

from pgucc.nucleo import validacion


class LectorPcapDpkt:
    def enviados(self, ruta, mac):
        """Paquetes IPv4 del pcap cuya MAC de origen es `mac` (lo que envía el host)."""
        mac = mac.lower()
        out = []
        with open(ruta, "rb") as f:
            try:
                for ts, buf in dpkt.pcap.Reader(f):
                    p = validacion.decodificar(float(ts), buf)
                    if p is not None and p.src_mac == mac:
                        out.append(p)
            except dpkt.NeedData:
                pass                    # último registro cortado (tcpdump matado)
        return out
