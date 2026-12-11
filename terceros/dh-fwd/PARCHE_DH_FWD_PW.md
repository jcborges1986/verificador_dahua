# Parche a dh-fwd: contraseña por variable de entorno (`DH_FWD_PW`)

El `bin/dh-fwd.exe` de este proyecto está compilado desde el código de
`undervolter/dh-fwd` (0.2.1) **con un parche** para que la contraseña del
equipo no viaje en la línea de comandos del proceso.

## Por qué

Pasar la contraseña por `--creds usuario:contraseña` la deja visible en la
línea de comandos del proceso mientras dura el túnel: legible por otros procesos
del mismo usuario o de un administrador, por la auditoría de creación de
procesos de Windows (Event ID 4688 / Sysmon ID 1) y por la telemetría de muchos
EDR/antivirus. El parche permite pasarla por variable de entorno, cerrando esos
canales (la variable todavía la puede leer un proceso del mismo usuario/admin,
pero ya no se registra en auditoría ni telemetría).

## El parche (`core/cli.go`)

> **Lo que se compila de verdad (11/12/2026)** es la versión mínima: solo `DH_FWD_PW`, leída si no se pasó `--password`, justo antes del bloque `if creds != ""`. Es lo único que usa el verificador (el usuario va en `--username`). `DH_FWD_CREDS` y `DH_FWD_USER`, descritas abajo, son una variante más completa que no está en el binario.

Justo **antes** del bloque `if creds != "" { ... }` que parsea `--creds`, y
dejando ese bloque intacto, se añade la lectura desde entorno:

```go
	// Credentials may also arrive via environment variables so the password
	// never appears in the process command line (readable by same-user/admin
	// processes, 4688/Sysmon auditing and EDR telemetry). Precedence: --creds,
	// then DH_FWD_CREDS ("user:pass"), then DH_FWD_USER / DH_FWD_PW.
	if creds == "" {
		if envCreds := os.Getenv("DH_FWD_CREDS"); envCreds != "" {
			creds = envCreds
		}
	}

	// ... (bloque original: if creds != "" { parsea user:pass; dtype=1 }) ...

	if envUser := os.Getenv("DH_FWD_USER"); envUser != "" && username == "" {
		username = envUser
	}
	if envPw := os.Getenv("DH_FWD_PW"); envPw != "" && password == "" {
		password = envPw
		if dtype == 0 {
			dtype = 1
		}
	}
```

(El bloque `if envUser`/`if envPw` va **después** del `if creds != "" { ... }`.)

## Variables soportadas

| Variable | Efecto |
|---|---|
| `DH_FWD_CREDS` | `usuario:contraseña` (equivalente a `--creds`; activa type 1) |
| `DH_FWD_USER`  | usuario (si no se pasó `--username`) |
| `DH_FWD_PW`    | contraseña (activa type 1); el usuario va aparte |

Precedencia: `--creds` > `DH_FWD_CREDS` > (`--username`/`--password` o
`DH_FWD_USER`/`DH_FWD_PW`).

## Cómo lo usa el verificador

`netsd.py` → `_lanzar_dhfwd` lanza:

```
dh-fwd.exe <SN> --app <dmss|smartpss> --username <usuario> --type 1 --port <local>:37777 -y
```

con `DH_FWD_PW=<contraseña>` en el entorno del subproceso. Verificado: la
contraseña no aparece en `Win32_Process.CommandLine`.

## Reconstruir

```
cd <fuente de dh-fwd con el parche aplicado>
go build -o dh-fwd.exe .
copy /Y dh-fwd.exe <proyecto>\bin\dh-fwd.exe
```

Si se re-descarga dh-fwd de cero, hay que **reaplicar el parche** de arriba
antes de compilar; si no, `bin/dh-fwd.exe` será el binario de serie (que solo
acepta `--creds`) y el verificador, que ya no pasa `--creds`, no le daría la
contraseña.
