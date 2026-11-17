# Experimento LSTM (Parte 2, 2.7): Python 3.10 + PyTorch CPU. Va aparte del
# trainer (sklearn 0.24 / Python 3.8) para no tocar las versiones que deben
# coincidir con el controller. scikit-learn aquí solo se usa para métricas.
FROM python:3.10-slim

# "+cpu" obliga a la variante sin CUDA (~200 MB en vez de ~2 GB); el resto de
# las dependencias viene de PyPI.
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu \
        torch==2.4.1+cpu numpy==1.26.4 pandas==2.2.2 scikit-learn==1.5.2 pyyaml==6.0.2

COPY docker/pgucc /usr/local/bin/pgucc
RUN chmod +x /usr/local/bin/pgucc

ENV PYTHONPATH=/opt/pgucc PYTHONDONTWRITEBYTECODE=1 HOME=/tmp OMP_NUM_THREADS=4
WORKDIR /opt/pgucc
