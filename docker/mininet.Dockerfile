# Mininet + OVS (Ubuntu 22.04, Python 3.10). Aquí corren la red, el generador
# de tráfico y tcpdump. El código NO se copia: se monta desde el repo (ver
# docker-compose.yml), así un cambio no exige reconstruir la imagen.
FROM martimy/mininet

RUN apt-get update && apt-get install -y --no-install-recommends \
        hping3 iperf3 tcpdump curl iputils-ping net-tools procps \
    && rm -rf /var/lib/apt/lists/*

# dpkt: lector de pcap liviano para la validación y la tasa real (incremento 1.5).
RUN pip install --no-cache-dir dpkt==1.9.8

COPY docker/pgucc /usr/local/bin/pgucc
COPY docker/mininet-entrypoint.sh /mininet-entrypoint.sh
RUN chmod +x /usr/local/bin/pgucc /mininet-entrypoint.sh

ENV PYTHONPATH=/opt/pgucc PYTHONDONTWRITEBYTECODE=1 SHELL=/bin/bash
WORKDIR /opt/pgucc
ENTRYPOINT ["/mininet-entrypoint.sh"]
