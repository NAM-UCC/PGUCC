# Ryu 4.34 + FlowManager (Alpine 3.13, Python 3.8). Aquí corren el reenvío, el
# colector de port stats (1.4) y el defensor (Parte 3).
FROM martimy/ryu-flowmanager

# Bibliotecas del defensor: las MISMAS versiones con que se entrenaron los
# modelos (docker/requirements-ml.txt). En Alpine se instalan precompiladas
# con apk; pip las compilaría desde cero.
USER root
RUN apk add --no-cache py3-numpy=1.19.5-r0 py3-scipy=1.5.2-r0 \
        py3-scikit-learn=0.24.0-r0 py3-joblib=1.0.0-r0
USER auser

ENV PYTHONPATH=/opt/pgucc PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/pgucc
