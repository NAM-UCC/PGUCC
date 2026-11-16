# Ryu 4.34 + FlowManager (Alpine 3.13, Python 3.8). Aquí corren el reenvío y,
# desde el incremento 1.4, el colector de port stats. Las bibliotecas de ML
# para el defensor se agregan en la Parte 3, no antes.
FROM martimy/ryu-flowmanager

ENV PYTHONPATH=/opt/pgucc PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/pgucc
