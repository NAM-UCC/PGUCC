# Entrenamiento (Parte 2): Python 3.8 con las MISMAS versiones de
# scikit-learn/joblib/numpy/scipy que el controller (docker/requirements-ml.txt),
# para que el modelo guardado cargue en el defensor sin conversiones.
# El código no se copia: se monta desde el repo (docker-compose.yml).
FROM python:3.8-slim

COPY docker/requirements-ml.txt docker/requirements-trainer.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements-trainer.txt

COPY docker/pgucc /usr/local/bin/pgucc
RUN chmod +x /usr/local/bin/pgucc

ENV PYTHONPATH=/opt/pgucc PYTHONDONTWRITEBYTECODE=1 HOME=/tmp \
    MPLCONFIGDIR=/tmp/matplotlib
WORKDIR /opt/pgucc
EXPOSE 8888
