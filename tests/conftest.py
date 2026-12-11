"""Para todas las pruebas: el historial de la prueba P2P sin contraseña
(netsd._ruta_historial_p2p) va a una carpeta temporal, no al del técnico."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def _historial_p2p_temporal(tmp_path, monkeypatch):
    import netsd
    ruta = str(tmp_path / "historial_p2p.json")
    monkeypatch.setattr(netsd, "_ruta_historial_p2p", lambda: ruta)
    # Ni la IP pública de este PC (sin consultas a Internet en las pruebas)
    import portable
    monkeypatch.setattr(portable, "ip_publica_de_esta_red", lambda: None)
    yield
