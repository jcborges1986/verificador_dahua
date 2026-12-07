"""Logs con tope de tamaño: 10 MB por archivo y 5 copias (.1 a .5; la más vieja se borra).

El visor y el auditor escriben el mismo logs\\dahua_auditor.log desde procesos distintos.
El RotatingFileHandler normal deja el archivo abierto todo el rato y en Windows no se
puede renombrar un archivo que otro proceso tiene abierto: al rotar daba
PermissionError en cada línea (y "--- Logging error ---" en la consola) mientras el otro
programa siguiera abierto. Aquí:
- el archivo se abre para escribir cada registro y se cierra enseguida (modo "a"), así que
  ningún proceso lo retiene;
- para rotar, primero se aparta el archivo con un rename atómico: si otro proceso lo tiene
  abierto justo en ese momento falla ahí, sin haber tocado las copias, y se reintenta
  en 60 s (no en cada línea);
- antes de rotar se vuelve a mirar el tamaño: si otro proceso ya rotó, no se rota dos veces.
Sin dependencias (concurrent-log-handler no está instalado).
"""
import logging
import logging.handlers
import os
import time

MAX_BYTES = 10 * 1024 * 1024
COPIAS = 5
REINTENTO_S = 60.0


def rotar_archivo(ruta, max_bytes=MAX_BYTES, copias=COPIAS):
    """Si ruta llega a max_bytes: ruta.(copias-1) -> ruta.copias, ..., ruta -> ruta.1.
    True si rotó; False si no hacía falta o no se pudo (otro proceso lo tiene abierto)."""
    try:
        if os.path.getsize(ruta) < max_bytes:
            return False
    except OSError:
        return False
    aparte = f"{ruta}.rotando.{os.getpid()}"
    try:
        os.replace(ruta, aparte)  # falla si otro proceso lo tiene abierto: nada tocado
    except OSError:
        return False
    try:
        for i in range(copias - 1, 0, -1):
            origen = f"{ruta}.{i}"
            if os.path.exists(origen):
                os.replace(origen, f"{ruta}.{i + 1}")
    except OSError:
        pass  # una copia vieja ocupada: se pisa al mover la nueva
    try:
        os.replace(aparte, f"{ruta}.1")
    except OSError:
        pass  # queda como .rotando.<pid>: no se pierde
    return True


class ManejadorCompartido(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler que se puede compartir entre procesos en Windows (ver arriba)."""

    def __init__(self, ruta, max_bytes=MAX_BYTES, copias=COPIAS, encoding="utf-8"):
        super().__init__(ruta, mode="a", maxBytes=max_bytes, backupCount=copias,
                         encoding=encoding, delay=True)
        self._no_antes_de = 0.0

    def shouldRollover(self, record):
        if self.maxBytes <= 0 or time.monotonic() < self._no_antes_de:
            return False
        try:
            return os.path.getsize(self.baseFilename) >= self.maxBytes
        except OSError:
            return False

    def doRollover(self):
        self._cerrar_archivo()
        if not rotar_archivo(self.baseFilename, self.maxBytes, self.backupCount):
            self._no_antes_de = time.monotonic() + REINTENTO_S

    def emit(self, record):
        try:
            super().emit(record)
        finally:
            self._cerrar_archivo()

    def _cerrar_archivo(self):
        if self.stream:
            try:
                self.stream.close()
            except OSError:
                pass
            self.stream = None
