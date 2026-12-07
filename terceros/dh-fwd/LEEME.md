# dh-fwd.exe (túnel P2P por número de serie)

El verificador usa `bin\dh-fwd.exe` para abrir un túnel P2P hacia el equipo a partir de
su número de serie (lo lanza como programa aparte; no forma parte de este código).
**El binario no viene en este repositorio**: se compila desde su código fuente.

## Origen

- Proyecto: https://github.com/undervolter/dh-fwd (Go).
- Licencia: la de ese repositorio. Copia su archivo `LICENSE` aquí, como
  `terceros\dh-fwd\LICENSE`, para que `build.bat` la reparta con el verificador.

## Cambios que necesita el verificador

1. **Contraseña por variable de entorno** (`DH_FWD_PW`, `DH_FWD_USER`, `DH_FWD_CREDS`),
   para que no aparezca en la línea de comandos del proceso. Detalle en
   [PARCHE_DH_FWD_PW.md](PARCHE_DH_FWD_PW.md).
2. **Recepción PTCP más paciente**: al faltar un trozo, esperar hasta 4 s (repitiendo
   el ACK) en vez de saltarlo a los 250 ms, y búfer de reordenación de 4096 segmentos.
   Sin esto, por conexiones con pérdidas el video llegaba roto y lento.

## Compilar

```
git clone https://github.com/undervolter/dh-fwd.git
cd dh-fwd
REM aplica los cambios de arriba
go build -o dh-fwd.exe .
copy /Y dh-fwd.exe <este repositorio>\bin\dh-fwd.exe
```

Al compilar el verificador, `tools\fuente_verificador.py` guarda dentro del .exe la huella
SHA-256 de `bin\dh-fwd.exe`: el verificador solo usará un `dh-fwd.exe` de fuera (del USB)
si su huella coincide.
