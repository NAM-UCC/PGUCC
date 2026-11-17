"""
La red: LSTM de una capa sobre la secuencia de N ventanas → lineal → logit.
Desbalance compensado con pos_weight = negativos / positivos (equivale a los
pesos "balanced" de los modelos de sklearn). Configuración FIJA (sin rejilla):
el experimento compara una LSTM razonable, no la mejor LSTM posible.
"""

import numpy as np
import torch
from torch import nn

CONFIG = {"oculta": 32, "epocas": 12, "lote": 256, "lr": 1e-3}


class Red(nn.Module):
    def __init__(self, entradas, oculta):
        super().__init__()
        self.lstm = nn.LSTM(entradas, oculta, batch_first=True)
        self.salida = nn.Linear(oculta, 1)

    def forward(self, x):
        _, (h, _) = self.lstm(x)
        return self.salida(h[-1]).squeeze(-1)


def entrenar(S, y, semilla, config=CONFIG):
    torch.manual_seed(semilla)
    np.random.seed(semilla)
    red = Red(S.shape[-1], config["oculta"])
    pos = float(y.sum())
    perdida = nn.BCEWithLogitsLoss(pos_weight=torch.tensor((len(y) - pos) / max(pos, 1.0)))
    opt = torch.optim.Adam(red.parameters(), lr=config["lr"])
    X = torch.from_numpy(S)
    Y = torch.from_numpy(y.astype(np.float32))
    gen = torch.Generator().manual_seed(semilla)
    red.train()
    for _ in range(config["epocas"]):
        orden = torch.randperm(len(Y), generator=gen)
        for i in range(0, len(Y), config["lote"]):
            b = orden[i:i + config["lote"]]
            opt.zero_grad()
            perdida(red(X[b]), Y[b]).backward()
            opt.step()
    return red


def puntaje(red, S):
    red.eval()
    with torch.no_grad():
        return torch.sigmoid(red(torch.from_numpy(S))).numpy().astype(float)
