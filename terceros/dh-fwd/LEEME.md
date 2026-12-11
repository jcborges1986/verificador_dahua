# dh-fwd.exe (túnel P2P por número de serie)

El verificador usa `bin\dh-fwd.exe` para abrir un túnel P2P hacia el equipo a partir de
su número de serie (lo lanza como programa aparte; no forma parte de este código).
**El binario no viene en este repositorio**: se compila desde su código fuente.

## Origen

- Proyecto: https://github.com/undervolter/dh-fwd (Go). Versión en uso: 0.2.1 más el
  arreglo del keepalive RTSP (commit `d8e0d53` de la rama principal, 11/12/2026).
- Licencia: MIT (© 2026 undervolter); copia en `terceros\dh-fwd\LICENSE`, que build.bat reparte con el verificador.

## Cambios que necesita el verificador

1. **Contraseña por variable de entorno** (`DH_FWD_PW`, `DH_FWD_USER`, `DH_FWD_CREDS`),
   para que no aparezca en la línea de comandos del proceso. Detalle en
   [PARCHE_DH_FWD_PW.md](PARCHE_DH_FWD_PW.md).
2. **Recepción PTCP más paciente**: al faltar un trozo, esperar hasta 4 s (repitiendo
   el ACK) en vez de saltarlo a los 250 ms, y búfer de reordenación de 4096 segmentos.
   Sin esto, por conexiones con pérdidas el video llegaba roto y lento.
3. **Sin consulta de actualizaciones**: no pregunta «do you want to update? (y/n)» ni se
   reemplaza a sí mismo por el binario de GitHub (que no lleva estos cambios y no
   coincidiría con la huella). Escribe «(update check disabled: dahua auditor build)».

## Compilar

```
git clone https://github.com/undervolter/dh-fwd.git
cd dh-fwd
git checkout d8e0d53
REM aplica los cambios de arriba
go build -trimpath -ldflags "-s -w" -o dh-fwd.exe .
copy /Y dh-fwd.exe <este repositorio>\bin\dh-fwd.exe
```

Al compilar el verificador, `tools\fuente_verificador.py` guarda dentro del .exe la huella
SHA-256 de `bin\dh-fwd.exe`: el verificador solo usará un `dh-fwd.exe` de fuera (del USB)
si su huella coincide.
