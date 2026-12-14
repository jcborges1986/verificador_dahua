<p align="center">
  <img src="docs/img/banner.svg" alt="Verificador Dahua: comprueba cámaras, DVR, XVR y NVR Dahua sin cambiar nada" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jcborges1986/verificador_dahua/actions/workflows/pruebas.yml"><img src="https://github.com/jcborges1986/verificador_dahua/actions/workflows/pruebas.yml/badge.svg" alt="Pruebas"></a>
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/github/v/release/jcborges1986/verificador_dahua?label=versi%C3%B3n&color=0f766e" alt="Última versión"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-GPL--3.0-1d4ed8" alt="Licencia GPL-3.0"></a>
  <img src="https://img.shields.io/badge/Windows-64%20bits-0078D6" alt="Windows de 64 bits">
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/badge/VirusTotal-an%C3%A1lisis%20en%20la%20release-394EFF?logo=virustotal&logoColor=white" alt="Análisis de VirusTotal en las notas de la release"></a>
</p>

<p align="center">
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/badge/Descargar%20para%20Windows-%C3%BAltima%20versi%C3%B3n-22c55e?style=for-the-badge&logo=windows&logoColor=white" alt="Descargar la última versión"></a>
</p>

<p align="center"><b>Español</b> · <a href="README.en.md">English</a></p>

Herramienta para **comprobar, sin cambiar nada**, si cámaras, DVR, XVR y NVR Dahua
tienen vulnerabilidades conocidas o configuraciones peligrosas. Pensada para llevarla en
un USB a casa del cliente: se abre con doble clic, no se instala y no deja datos en su PC.

> **Solo mira.** El verificador no tiene código para cambiar contraseñas, cuentas, hora,
> firmware ni configuración de los equipos, ni para revisar otros equipos de la red: esas
> funciones no existen en este repositorio y, al compilar, `tools/fuente_verificador.py`
> vuelve a comprobarlo y para la compilación si aparece alguna orden que escriba en un
> equipo.

> **Úsalo solo en equipos que te pertenezcan o con autorización expresa de su dueño.**
> Para revisar una red local el programa pide escribir `AUTORIZO` y deja anotado quién,
> para qué cliente y cuándo. Ver [SECURITY.md](SECURITY.md) (uso autorizado y cómo avisar
> de un fallo de seguridad).

![Revisión de una red local: semáforo por equipo, CVE y P2P sin contraseña](docs/img/ventana_red_local.png)

<sub>Capturas con datos de ejemplo: los números de serie, el cliente y las IP no son de
equipos reales.</sub>

## Inicio rápido

1. **Descarga** de la [última versión](https://github.com/jcborges1986/verificador_dahua/releases/latest)
   el `.exe` (un solo archivo) o el `.zip` (el mismo programa en carpeta). Si tu antivirus
   bloquea el `.exe`, usa el `.zip`; en las notas de la versión están su huella SHA-256 y
   el análisis de VirusTotal.
2. **Ábrelo con doble clic**, sin instalar. La primera vez pide aceptar la licencia de Dahua
   y descarga su NetSDK oficial (unos 31 MB, solo esa vez hace falta Internet).
3. **Elige qué comprobar**: un número de serie, una IP o dominio, los equipos de la red
   local o una auditoría completa con contraseña. Los resultados quedan en `reportes\`
   junto al programa. El botón «Ayuda» abre el manual en PDF.

## Qué comprueba, de un vistazo

| Modo | Qué mira | ¿Contraseña? |
|---|---|:---:|
| **Número de serie** | Si está en línea, si abre el túnel P2P o da video sin contraseña, Telnet abierto | No |
| **IP o dominio** | Qué puertos responden y quién contesta, si es un Dahua y su serie, video sin clave, Telnet, P2P sin contraseña y si su acceso está abierto en internet | No |
| **Red local** | Modelo, firmware, vulnerabilidades (CVE) por modelo y versión, equipos sin inicializar, P2P sin contraseña | No (pide escribir `AUTORIZO`) |
| **Auditoría completa** | Informe en Word y PDF: nivel de riesgo, alertas con su solución, anexo técnico por equipo, qué vería un atacante e imagen de cada cámara | Sí |

La lista de vulnerabilidades sale de NVD (NIST) y del catálogo KEV de CISA, y se puede poner
al día desde el programa. El detalle de cada modo está en [Qué hace](#qué-hace).

---

## Cómo se ve

**Por número de serie** (nubes P2P de Dahua): si está en línea, si abre el P2P o da el
video sin contraseña.

![Comprobación por número de serie](docs/img/por_numero_de_serie.png)

**Por IP o dominio** (pública, de la red local o DDNS): qué puertos del equipo responden,
si es un Dahua y su serie, y si su acceso está abierto en internet.

![Comprobación por IP](docs/img/por_ip.png)

**Mientras revisa**, el registro muestra cada paso:

![Registro en vivo de la revisión](docs/img/registro_en_vivo.png)

**Informe de la auditoría completa con contraseña** (Word y PDF): portada con el nivel de
riesgo, qué conviene hacer, anexo técnico por equipo, alertas con su solución, qué vería
un atacante desde el grabador y la imagen de cada cámara. El PDF se hace también en una
PC sin Microsoft Office ni lector de PDF, y al terminar el verificador ofrece abrirlo.

<a href="docs/ejemplo/Informe_ejemplo.pdf"><img src="docs/img/informe_portada.png" width="32%" alt="Portada y resumen para el cliente"></a>
<a href="docs/ejemplo/Informe_ejemplo.pdf"><img src="docs/img/informe_alertas.png" width="32%" alt="Alertas de seguridad"></a>
<a href="docs/ejemplo/Informe_ejemplo.pdf"><img src="docs/img/informe_atacante.png" width="32%" alt="Qué vería un atacante e imagen de cada cámara"></a>

[Informe de ejemplo completo (PDF, 8 páginas)](docs/ejemplo/Informe_ejemplo.pdf): un NVR
inventado, con imágenes de cámara dibujadas (no son fotos de ningún sitio); se genera con [`tools/informe_ejemplo.py`](tools/informe_ejemplo.py), con las
mismas funciones que una auditoría real.

---

## Qué hace

1. **Por número de serie** (nubes P2P de Dahua): si el equipo está en línea, si acepta el
   túnel P2P sin contraseña, si da video sin clave y si tiene Telnet abierto.
2. **Por IP o dominio** (una IP pública, una de la red local o un DDNS, con `:puerto` si
   no es el de fábrica), sin contraseña: qué puertos responden y quién contesta en ellos
   (el grabador, el router o un proxy de tu red), si es un Dahua y su número de serie (por
   la web), video sin clave, Telnet y, con esa serie, P2P sin contraseña. En una IP pública
   avisa si el acceso del propio equipo (NetSDK o su web) está abierto en internet; en la
   red local saca además modelo, firmware y CVE por el broadcast. Por defecto solo prueba
   los puertos del equipo (los de fábrica de Dahua y el que escribas); los ~100 puertos
   típicos de una IP pública, solo si lo marcas, porque detrás del router puede haber otros
   aparatos del cliente y el permiso tiene que cubrir toda la IP.
3. **Equipos de esta red local** (búsqueda por broadcast y, si quieres, por la web de
   todo el segmento): modelo, firmware, vulnerabilidades (CVE) que le afectan por modelo y
   versión, si está sin inicializar y, por su serie, si tiene P2P sin contraseña.
4. **Auditoría completa con usuario y contraseña** (por serie, IP o una lista en Excel):
   lo mismo que el informe del Dahua Auditor, pero sin ofrecer correcciones. Aquí los ~100
   puertos típicos de su IP pública sí van por defecto (con la contraseña el dueño da
   permiso); se pueden quitar, y entonces solo se prueban los del propio equipo.
5. **Actualizar la lista de vulnerabilidades** (`cve_dahua.json`) desde NVD (NIST) y el
   catálogo KEV de CISA.

Además:

- **Informes cifrados** (opcional): al cerrar, todo lo generado en `reportes\` se mete en
  un `.dhcif` cifrado con tu clave pública. En el USB solo va la pública: si se pierde,
  nadie puede leer los informes. Se abren en tu PC con la clave privada o con una hoja de
  recuperación en papel.
- **Portable en un solo .exe**: un lanzador (`tools/lanzador_portable.cs`) lleva el
  verificador comprimido dentro y la primera vez lo descomprime en `VerificadorDahua_programa`
  junto al .exe (no en %TEMP%); las siguientes lo reutiliza si sus archivos siguen intactos.
  Los resultados quedan junto al .exe.
- **Carga de DLL endurecida**: las DLL solo se buscan en la carpeta del programa y en
  System32, nunca en el directorio actual ni en el PATH.
- **Lista de CVE y `dh-fwd.exe` de confianza**: el .exe lleva dentro sus huellas SHA-256 y
  solo usa versiones de fuera (del USB) si coinciden.
- Interfaz en **español e inglés**.

## Requisitos

- **Windows de 64 bits** (el NetSDK de Dahua solo existe para Windows).
- **Python 3.12 o posterior** de [python.org](https://www.python.org) (para ejecutar desde
  el código o compilar; el .exe compilado no necesita Python).
- Los paquetes de `requirements.txt`.
- El **NetSDK oficial de Dahua para Python** (el paquete `NetSDK` y sus DLL). No está en
  PyPI y **no se incluye en este repositorio**: es software de Dahua con su propia
  licencia, no software libre. No hace falta buscarlo a mano:
  - **al abrir el verificador** desde el código, si faltan sus DLL, avisa de que va a
    descargar el NetSDK oficial de la web de Dahua (con su licencia, aparte de la GPL),
    pide aceptarlo, lo baja, comprueba su huella SHA-256, deja sus DLL en `dll\`, instala
    el paquete `NetSDK` de Python y se vuelve a abrir;
  - o, antes, una sola vez: **`descargar_sdk.bat`** (lo mismo, por consola; `build.bat`
    también lo ofrece si falta).

  Si la descarga falla (Dahua cambió el enlace, pide registro, no hay internet...), se
  explica cómo hacerlo a mano: bajar `General_NetSDK_Eng_Python_win64...` de la
  [página de SDK de Dahua](https://previous-depp.dahuasecurity.com/integration/guide/download/sdk)
  y ejecutar `descargar_sdk.bat --zip <archivo .zip>` (añade `--sin-verificar` si es otra
  versión). La versión, el enlace y la huella esperados están al principio de
  [`sdk_dahua.py`](sdk_dahua.py). Las DLL las copia luego `build.bat` al compilado.

  El **.exe compilado tampoco lleva nada de Dahua dentro**: ni las DLL ni el módulo
  `NetSDK` de Python (`build.bat` lo excluye). Los carga de su carpeta `dll\` (las DLL y
  `dll\python\NetSDK\`); si faltan, el .exe los descarga igual la primera vez que se abre
  (o con `VerificadorDahua.exe --instalar-sdk`). Al final, `build.bat` pregunta si
  subir a GitHub: si dices que sí, prepara el `.zip` y el `.exe` de la Release
  (`dist\Release\`, sin la carpeta `dll\`), los pasa por VirusTotal, enseña el resultado y,
  si confirmas, publica la Release con `gh` (ver [`tools/publicar_release.py`](tools/publicar_release.py);
  la clave de VirusTotal va en `%LOCALAPPDATA%\DahuaAuditor\vt_api_key.txt` o en `VT_API_KEY`).
  Si dices que no, pregunta si preparar solo el `.zip`.
- **`sdk_extra\`** (opcional, recomendado): las DLL de soporte P2P del NetSDK de Dahua que
  algunas versiones del paquete instalado no traen (`P2PDll.dll`, `p35114_sdk.dll`,
  `dslalien.dll`, `SIPClient.dll` y, si las tienes, `RootCert.cer`, `netServer.pem`,
  `public.pem`), de 64 bits, sacadas del NetSDK de Dahua. No se versionan (están en
  `.gitignore`). Ver *Compilar*.
- **`bin\dh-fwd.exe`** (opcional, para el túnel P2P por número de serie). No se incluye:
  ver [terceros/dh-fwd/LEEME.md](terceros/dh-fwd/LEEME.md).
- **.NET Framework 4** (viene con Windows) para compilar el lanzador del portable de un
  solo .exe.

## Instalación

```bat
git clone <url de este repositorio> "verificador dahua"
cd "verificador dahua"
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
descargar_sdk.bat          :: NetSDK oficial de Dahua (o lo ofrece el verificador al abrirse)
```

## Uso

Desde el código fuente:

```bat
python verificador.py             :: la ventana
python verificador.py --consola   :: el menú de texto
```

Compilado (ver abajo): doble clic en `dist\VerificadorDahua\verificador\VerificadorDahua.exe`
o en el portable de un solo .exe que generes.

Los resultados se guardan en `reportes\` junto al programa (o junto al .exe del portable).

### Informes cifrados

Una sola vez, en tu PC:

```bat
python cifrado_informes.py generar                :: par de claves (la privada con contraseña)
python cifrado_informes.py generar-recuperacion   :: hoja de recuperación en papel (recomendado)
```

Las claves se guardan en `%LOCALAPPDATA%\DahuaAuditor\` (nunca en el repositorio). Vuelve
a compilar con `build.bat` para que el verificador lleve la clave pública dentro. Para
abrir los informes:

```bat
python cifrado_informes.py abrir <archivo.dhcif o carpeta> [destino]
python cifrado_informes.py abrir-recuperacion <archivo.dhcif o carpeta> [destino]
```

### Lista de vulnerabilidades

`cve_dahua.json` viene con el repositorio. Para ponerla al día:

```bat
python tools\actualizar_cve.py
```

## Compilar

```bat
build.bat
```

Deja en `dist\VerificadorDahua\`:

```
verificador\VerificadorDahua.exe   (+ _internal, dll del NetSDK y licencias)
bin\lanzador_portable.bin          (pieza del portable de un solo .exe; no se abre)
bin\dh-fwd.exe                     (si lo pusiste en bin\)
cve_dahua.json, licencias\, version.txt
```

Y, al lado, **el portable en un solo archivo: `dist\VerificadorDahua.exe`** (con su
huella `dist\VerificadorDahua.exe.sha256`), el que se copia al USB. Cada compilación lo
reemplaza. Necesita el lanzador (`csc.exe`, .NET Framework 4); sin él, `build.bat` avisa
y queda solo la carpeta.

El programa en carpeta es `dist\VerificadorDahua\verificador\VerificadorDahua.exe`. El
lanzador de `bin\` va como `.bin` porque solo no sirve: es la pieza a la que se pega el
portable para hacer el .exe de un solo archivo (si se abre un lanzador sin el portable
dentro, avisa de que es el lanzador vacío y de cómo generar el portable).

Pasos: recorte de solo lectura y huellas internas (`tools/fuente_verificador.py`),
datos de versión de los .exe (`tools/version_info.py`; el lanzador lleva los mismos),
PyInstaller, la carpeta `dll` solo con el NetSDK oficial y los runtimes de Microsoft
(`tools/dll_verificador.py`), los créditos y licencias de terceros
(`tools/licencias_terceros.py`) y el portable de un solo .exe
(`python tools\generar_portable.py --exe dist\VerificadorDahua.exe`; cifra los informes
si el verificador compilado sabe, salvo con `--sin-cifrar`).

**DLL que el paquete NetSDK no trae (`sdk_extra\`):** `tools/dll_verificador.py` toma
primero todo del paquete NetSDK instalado (`NetSDK\Libs\win64`). Lo que falte (las DLL de
soporte P2P que usa `dhnetsdk.dll` para el login P2P/Cloud y los certificados del SDK)
lo busca en `sdk_extra\` del repositorio y, si está definida, en la carpeta de la
variable `DAHUA_SDK_EXTRA` (`set DAHUA_SDK_EXTRA=C:\ruta\al\NetSDK\win64`), y dice de
dónde salió cada una. Pon ahí solo las de 64 bits del NetSDK de Dahua (nunca las de
ConfigTool). Sin ellas el programa funciona, pero avisa al arrancar y el login P2P puede
fallar.

**Los datos de uso no se pierden al recompilar:** si `dist\VerificadorDahua` tiene
`verificador\reportes`, `verificador\datos_pc`, `verificador\logs`, `reportes` o `logs`,
`build.bat` los aparta en `dist\_datos_conservados\` y los devuelve a su sitio al final
(si la compilación falla, en la siguiente). El portable nunca los lleva.

Otros formatos del portable (carpeta o .zip), preguntando el destino:

```bat
python tools\generar_portable.py
```

**Firma digital (opcional):** con un certificado de firma de código instalado, pon su
huella en `FIRMA_CERT` antes de compilar (`set FIRMA_CERT=0123...`). Hace falta
`signtool.exe` (Windows SDK).

**Manual en PDF**, en español (`docs\Manual_Verificador_Portable.pdf`) y en inglés
(`docs\Manual_Verificador_Portable_en.pdf`): «Ayuda» abre el del idioma de la ventana y
`build.bat` copia los dos junto al programa. Se generan desde `docs\manual\manual.html` y
`docs\manual\manual_en.html` con

```bat
powershell -ExecutionPolicy Bypass -File docs\manual\generar.ps1
```

Por cada idioma abre la ventana con datos de ejemplo inventados (no se conecta a nada), hace
las capturas, las marca, imprime el PDF con Edge y renueva también las capturas de este README
(`docs\img`). Hay que generarlo antes de `build.bat` para que el portable lleve el nuevo.

## Pruebas

```bat
python -m pytest tests
```

Las que necesitan el NetSDK, una pantalla o Windows se saltan solas si no están.
GitHub Actions las pasa en cada cambio (`.github/workflows/pruebas.yml`).

## Estructura

```
verificador.py            el programa (arranque)
netsd.py                  motor: conexión con los equipos, comprobaciones e informes
netsd_tipos.py, netsd_diagnostico_p2p.py   partes del motor
portable.py               menú de texto, verificación por serie y de la red, portable
ventana_portable.py       la ventana
movimiento_lateral.py     lo que se ve desde el grabador, solo con lo ya leído
cifrado_informes.py       informes cifrados (.dhcif)
idioma.py, textos_en.json español / inglés
cve_dahua.json            vulnerabilidades conocidas (NVD y CISA KEV)
tools\                    compilación, lanzador del portable, licencias
docs\manual\              el manual: texto (manual.html), capturas y PDF (generar.ps1)
terceros\dh_p2p\          protocolo P2P de Dahua (dh-p2p, MIT)
terceros\dh-fwd\          cómo compilar dh-fwd.exe (no incluido)
tests\                    pruebas
```

## Qué no incluye este repositorio

- **Ninguna DLL ni librería de Dahua** (NetSDK): son software propietario de Dahua y no
  se redistribuyen aquí. Cada uno instala el paquete oficial.
- **`dh-fwd.exe`**: se compila desde su código.
- **Claves, certificados, informes, registros ni datos de clientes**: están en
  `.gitignore`. Los números de serie e IP que aparecen en el código y en las pruebas son
  de ejemplo.

## Relación con el Dahua Auditor

Este verificador nació como el «portable de verificación» (opción 24) del Dahua Auditor,
la herramienta completa del mismo autor, que sí puede corregir configuraciones. Aquí está
solo la parte que mira: algunos textos aún dicen «Usa el Auditor» para lo que no hace.

## Licencia

Copyright (C) 2026 Juan Borges.

Este programa es software libre: puedes redistribuirlo y/o modificarlo bajo los términos de la **Licencia Pública General de GNU, versión 3** (GPL-3.0), publicada por la Free Software Foundation, con un **permiso adicional** (sección 7 de la GPL-3.0) para usarlo y distribuirlo junto con las bibliotecas del NetSDK de Dahua, que siguen bajo la licencia de Dahua y no pasan a ser GPL. Se distribuye con la esperanza de que sea útil, pero SIN NINGUNA GARANTÍA. Texto completo en [LICENSE](LICENSE) y la excepción en [LICENSE-EXCEPTION.txt](LICENSE-EXCEPTION.txt) (en español y en inglés; vale la inglesa en caso de duda).

El código de terceros incluido conserva su licencia: `terceros/dh_p2p` (MIT) y la documentación de `terceros/dh-fwd` (MIT). El NetSDK de Dahua no forma parte de este repositorio.

## Créditos

Autor: **Juan Borges** — idea, diseño y pruebas con equipos reales. Código escrito con
ayuda de Claude (Anthropic).

- ¿Te es útil? Si quieres colaborar: [ko-fi.com/juanborges86](https://ko-fi.com/juanborges86)

Se apoya en el trabajo de otros:

- [khoanguyen-3fc/dh-p2p](https://github.com/khoanguyen-3fc/dh-p2p) — protocolo P2P de
  Dahua (MIT, © 2023 khoanguyen-3fc); copia adaptada en `terceros/dh_p2p/`.
- [undervolter/dh-fwd](https://github.com/undervolter/dh-fwd) — túnel P2P (MIT), ejecutado como programa aparte.
- NVD (NIST) y el catálogo KEV de CISA — vulnerabilidades. *This product uses data from
  the NVD API but is not endorsed or certified by the NVD.*
- DB-IP IP to City Lite (CC BY 4.0) — ubicación aproximada de IP, en base local.
  IP Geolocation by DB-IP (https://db-ip.com).
- Bibliotecas de Python: requests, python-docx, openpyxl, psutil, cryptography,
  xmltodict, Pillow, pypdf, fpdf2, segno, maxminddb y PyInstaller, cada una con su
  licencia (`tools/licencias_terceros.py` las reparte con el programa compilado).

Dahua, DMSS, SmartPSS y Easy4ip son marcas de Zhejiang Dahua Technology Co., Ltd. Este
proyecto no está hecho ni respaldado por Dahua.
