@echo off
REM ============================================================
REM  build.bat - Compila el Verificador Dahua (VerificadorDahua.exe)
REM
REM  Uso: doble clic, o desde cmd:  build.bat
REM  Necesita: Python 3.12+ con requirements.txt instalado, el paquete NetSDK oficial
REM  de Dahua (si falta, lo baja sdk_dahua.py / descargar_sdk.bat; ver README) y PyInstaller.
REM
REM  Deja en dist\VerificadorDahua:
REM    verificador\VerificadorDahua.exe (+ _internal, dll y licencias)
REM    bin\lanzador_portable.bin   (pieza del portable en un solo .exe; con csc.exe;
REM                                  NO se abre: generar_portable.py le pega el portable)
REM    bin\dh-fwd.exe              (si lo pusiste en bin\: ver terceros\dh-fwd\LEEME.md)
REM    cve_dahua.json, licencias\, version.txt
REM  Y el portable en un solo archivo: dist\VerificadorDahua.exe (+ .sha256), para el USB
REM  (con csc.exe; lo genera tools\generar_portable.py --exe).
REM  Al final pregunta si preparar el .zip para la Release de GitHub: dist\Release\
REM  VerificadorDahua_AAAAMMDD.zip y .exe de un solo archivo (+ .sha256), sin nada de Dahua.
REM  Los reportes, datos_pc y logs que hubiera en dist\VerificadorDahua se conservan.
REM  Otros formatos del portable (carpeta o .zip):  python tools\generar_portable.py
REM ============================================================

setlocal
cd /d "%~dp0"
set "DESTINO=dist\VerificadorDahua"

echo.
echo [1/7] Preparando la compilacion...
REM Un tunel dh-fwd que quedo abierto bloquea dist\.
taskkill /F /IM dh-fwd.exe >nul 2>&1
tasklist /FI "IMAGENAME eq VerificadorDahua.exe" | find /I "VerificadorDahua.exe" >nul
if not errorlevel 1 (
    echo [ERROR] El Verificador Dahua esta abierto. Cierralo y vuelve a ejecutar build.bat.
    pause
    exit /b 1
)
where pyinstaller >nul 2>&1
if errorlevel 1 (
    echo [ERROR] No encuentro PyInstaller: pip install -r requirements.txt
    pause
    exit /b 1
)
REM El NetSDK de Dahua no va en el repositorio (no es software libre): si falta el paquete
REM NetSDK de Python (de el salen las DLL, ver tools\dll_verificador.py), sdk_dahua.py avisa,
REM pide aceptar y lo baja de la web de Dahua.
python -c "import sys,importlib.util; sys.exit(0 if importlib.util.find_spec('NetSDK') else 1)"
if errorlevel 1 python sdk_dahua.py
python -c "import sys,importlib.util; sys.exit(0 if importlib.util.find_spec('NetSDK') else 1)"
if errorlevel 1 (
    echo [ERROR] Falta el paquete NetSDK de Dahua: ver descargar_sdk.bat y el README.
    pause
    exit /b 1
)
if exist build rmdir /S /Q build
if exist dist_tmp_verif rmdir /S /Q dist_tmp_verif
REM Los datos de uso (informes, configuracion de este PC y registros) NO se pierden: se
REM apartan en %CONSERVA% y vuelven a su sitio al final (o en la proxima compilacion
REM si esta falla). Si alguno no se puede apartar, no se borra nada.
set "CONSERVA=dist\_datos_conservados"
set "DATOS_USO="verificador\reportes" "verificador\datos_pc" "verificador\logs" "reportes" "logs""
set "APARTADO_OK=1"
for %%D in (%DATOS_USO%) do if exist "%DESTINO%\%%~D" (
    echo [i] Apartando %DESTINO%\%%~D en %CONSERVA%\%%~D
    robocopy "%DESTINO%\%%~D" "%CONSERVA%\%%~D" /E /MOVE /NFL /NDL /NJH /NJS /NP >nul
    if errorlevel 8 set "APARTADO_OK="
)
if not defined APARTADO_OK (
    echo [ERROR] No se pudieron apartar los datos de uso de %DESTINO% ^(reportes, datos_pc,
    echo         logs^): no borro nada. Lo ya apartado esta en %CONSERVA%.
    pause
    exit /b 1
)
if exist "%DESTINO%" rmdir /S /Q "%DESTINO%"
mkdir "%DESTINO%\bin"

echo.
echo [2/7] Lanzador del portable en un solo .exe (tools\lanzador_portable.cs)...
REM Se compila con el csc.exe que trae Windows (.NET Framework 4). Sin el, el portable
REM solo se puede hacer como carpeta o .zip.
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if exist "%CSC%" (
    REM Se compila en build\ y se deja en bin\ como .bin: solo (sin el portable pegado) no
    REM sirve para nada, y como .exe se abria por error.
    mkdir build >nul 2>&1
    "%CSC%" -nologo -codepage:65001 -target:winexe -optimize+ -out:"build\lanzador_portable.exe" -r:System.IO.Compression.dll -r:System.IO.Compression.FileSystem.dll -r:System.Windows.Forms.dll -r:System.Drawing.dll "tools\lanzador_portable.cs" >nul
    if errorlevel 1 (
        echo [AVISO] No se pudo compilar tools\lanzador_portable.cs: no habra portable de un solo .exe.
    ) else (
        move /Y "build\lanzador_portable.exe" "%DESTINO%\bin\lanzador_portable.bin" >nul
    )
) else (
    echo [AVISO] No esta csc.exe ^(.NET Framework 4^): no habra portable de un solo .exe.
)

echo.
echo [3/7] Recorte de solo lectura y huellas internas (tools\fuente_verificador.py)...
REM Deja en build\verificador_src el netsd.py y el movimiento_lateral.py RECORTADOS (sin
REM nada que cambie equipos ni revise otros equipos de la red) y huellas_internas.py
REM (huellas de la lista de CVE y de dh-fwd.exe que van dentro, y la clave publica para
REM cifrar los informes). Si queda alguna orden que cambie un equipo, NO se compila.
set "VERIF_SRC=%~dp0build\verificador_src"
python tools\fuente_verificador.py "%VERIF_SRC%"
if errorlevel 1 (
    echo [ERROR] El recorte de solo lectura fallo ^(ver arriba^): no se compila.
    call :restaurar_datos
    pause
    exit /b 1
)

echo.
echo [4/7] Compilando VerificadorDahua.exe con PyInstaller...
REM --exclude-module: modulos del Dahua Auditor que no existen en este repositorio; si
REM alguno apareciera, que no entre en el .exe. --optimize 2 quita docstrings y asserts.
REM NetSDK (el modulo de Python de Dahua) tampoco va dentro: es de Dahua. El .exe lo carga
REM de dll\python\NetSDK (lo pone ahi dll_verificador.py o la descarga de sdk_dahua.py).
set VERIF_DATOS=
if exist "%~dp0cve_dahua.json" set VERIF_DATOS=--add-data "%~dp0cve_dahua.json;."
if exist "%~dp0bin\dh-fwd.exe" set VERIF_DATOS=%VERIF_DATOS% --add-data "%~dp0bin\dh-fwd.exe;bin"
REM Datos de version del .exe (producto, autor, descripcion): sin ellos los antivirus
REM por aprendizaje automatico lo puntuan peor. Ver tools\version_info.py.
if not exist "%~dp0build" mkdir "%~dp0build"
python "%~dp0tools\version_info.py" "%~dp0build\version_info.txt"
pyinstaller --noconfirm --optimize 2 --onedir --console --name VerificadorDahua --version-file "%~dp0build\version_info.txt" --add-data "%~dp0textos_en.json;." --hidden-import idioma --hidden-import sdk_dahua --hidden-import actualizaciones --distpath dist_tmp_verif --workpath build\verificador --specpath build --paths "%~dp0terceros\dh_p2p" --hidden-import portable --hidden-import ventana_portable --hidden-import autor --hidden-import movimiento_lateral --hidden-import tunel_37777 --hidden-import helpers --hidden-import cryptography --hidden-import xmltodict --hidden-import tkinter --hidden-import statistics --hidden-import html --hidden-import urllib.parse --hidden-import avisos --hidden-import exportar_excel --hidden-import sello_tiempo --hidden-import netsd_tipos --hidden-import netsd_diagnostico_p2p --hidden-import equipos_comunes --hidden-import ubicacion --hidden-import registro_log --hidden-import maxminddb --hidden-import maxminddb.extension --exclude-module interfaz --exclude-module visor --exclude-module visor_mosaico --exclude-module visor_salud --exclude-module visor_directo --exclude-module visor_smd --exclude-module smd_indice --exclude-module movil --exclude-module movil_auditor --exclude-module ventana_movil --exclude-module visor_busqueda_objetos --exclude-module anpr_camara --exclude-module captura_manual --exclude-module clip_directo --exclude-module conteo --exclude-module salud_alarmas --exclude-module eventos_dahua --exclude-module ventana_avance --exclude-module numpy --exclude-module cv2 --exclude-module onnxruntime --exclude-module vigilancia --exclude-module NetSDK --paths "%~dp0." --hidden-import huellas_internas --hidden-import cifrado_informes %VERIF_DATOS% "%VERIF_SRC%\verificador.py"
if errorlevel 1 (
    echo [ERROR] PyInstaller fallo: no se compilo el Verificador Dahua.
    call :restaurar_datos
    pause
    exit /b 1
)
robocopy dist_tmp_verif\VerificadorDahua "%DESTINO%\verificador" /MIR /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 echo [AVISO] No se pudo copiar el Verificador Dahua a %DESTINO%\verificador.
rmdir /S /Q dist_tmp_verif >nul 2>&1
REM Marca: este verificador cifra los informes (lleva la clave publica dentro).
if exist "%VERIF_SRC%\cifra_informes.txt" copy /Y "%VERIF_SRC%\cifra_informes.txt" "%DESTINO%\verificador\" >nul

echo.
echo [5/7] DLL del NetSDK oficial y licencias...
REM Su carpeta dll: SOLO las DLL del NetSDK oficial (paquete NetSDK de Python) y los
REM runtimes de Microsoft. Este repositorio no trae ninguna DLL de Dahua.
python tools\dll_verificador.py "dist\VerificadorDahua\verificador\dll"
if errorlevel 1 echo [AVISO] No se pudo armar la carpeta dll: instala el paquete NetSDK oficial de Dahua.
REM Creditos y licencias de lo que lleva el verificador (TERCEROS.txt y cada licencia):
REM las licencias MIT, BSD, Apache, MPL y PSF piden repartir su aviso con el programa.
python tools\licencias_terceros.py "dist\VerificadorDahua\verificador\licencias"
REM La licencia del propio verificador (GPL-3.0): la abre «Acerca de» desde aqui.
copy /Y "LICENSE" "dist\VerificadorDahua\verificador\licencias\VerificadorDahua-LICENSE-GPL-3.0.txt" >nul
if errorlevel 1 echo [AVISO] No se pudo copiar LICENSE a verificador\licencias.
REM Y su excepcion de enlace para el NetSDK de Dahua (seccion 7 de la GPL-3.0).
copy /Y "LICENSE-EXCEPTION.txt" "dist\VerificadorDahua\verificador\licencias\VerificadorDahua-LICENSE-EXCEPTION-NetSDK.txt" >nul
if errorlevel 1 echo [AVISO] No se pudo copiar LICENSE-EXCEPTION.txt a verificador\licencias.
REM Avisos del software libre que llevan dentro las DLL del NetSDK de Dahua (OpenSSL, zlib,
REM boost...): el NetSDK pide repartirlos con sus DLL.
mkdir "%DESTINO%\licencias" >nul 2>&1
copy /Y "docs\licencias\NetSDK-software-libre.txt" "%DESTINO%\licencias\NetSDK-software-libre.txt" >nul
copy /Y "terceros\dh_p2p\LICENSE" "%DESTINO%\licencias\dh-p2p-LICENSE.txt" >nul
copy /Y "LICENSE" "%DESTINO%\licencias\VerificadorDahua-LICENSE-GPL-3.0.txt" >nul
copy /Y "LICENSE-EXCEPTION.txt" "%DESTINO%\licencias\VerificadorDahua-LICENSE-EXCEPTION-NetSDK.txt" >nul

echo.
echo [6/7] Lista de CVE, dh-fwd.exe y version...
if exist "cve_dahua.json" (
    copy /Y "cve_dahua.json" "%DESTINO%\cve_dahua.json" >nul
) else (
    echo [AVISO] No existe cve_dahua.json; generalo con: python tools\actualizar_cve.py
)
if exist "bin\dh-fwd.exe" (
    copy /Y "bin\dh-fwd.exe" "%DESTINO%\bin\dh-fwd.exe" >nul
    if exist "terceros\dh-fwd\LICENSE" copy /Y "terceros\dh-fwd\LICENSE" "%DESTINO%\licencias\dh-fwd-LICENSE.txt" >nul
) else (
    echo [AVISO] No esta bin\dh-fwd.exe: el verificador no podra abrir el tunel P2P por numero de serie.
)
if exist "docs\Manual_Verificador_Portable.pdf" copy /Y "docs\Manual_Verificador_Portable.pdf" "%DESTINO%\Manual_Verificador_Portable.pdf" >nul
if exist "docs\Manual_Verificador_Portable_en.pdf" copy /Y "docs\Manual_Verificador_Portable_en.pdf" "%DESTINO%\Manual_Verificador_Portable_en.pdf" >nul
python tools\version_build.py "%DESTINO%\version.txt"

REM Firma digital (opcional): con un certificado de firma de codigo instalado en Windows,
REM pon su huella en FIRMA_CERT antes de compilar (set FIRMA_CERT=0123...). Hace falta
REM signtool.exe (Windows SDK). portable.py firma tambien el portable de un solo .exe.
if not defined FIRMA_CERT goto fin_firma
set "SIGNTOOL="
for /f "delims=" %%S in ('dir /b /s "%ProgramFiles(x86)%\Windows Kits\10\bin\*x64\signtool.exe" 2^>nul') do set "SIGNTOOL=%%S"
if not defined SIGNTOOL echo [AVISO] FIRMA_CERT puesto pero no encuentro signtool.exe: instala el Windows SDK.
if not defined SIGNTOOL goto fin_firma
"%SIGNTOOL%" sign /sha1 %FIRMA_CERT% /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "%DESTINO%\verificador\VerificadorDahua.exe"
if exist "%DESTINO%\bin\dh-fwd.exe" "%SIGNTOOL%" sign /sha1 %FIRMA_CERT% /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "%DESTINO%\bin\dh-fwd.exe"
:fin_firma

echo.
echo [7/7] Portable de un solo archivo (dist\VerificadorDahua.exe)...
REM Va FUERA de %DESTINO% (no puede ir dentro de lo que empaqueta) y se reemplaza el de
REM la compilacion anterior. Se genera antes de devolver los datos de uso a su sitio:
REM el portable nunca lleva reportes, datos_pc ni logs.
set "PORTABLE_EXE=dist\VerificadorDahua.exe"
set "PORTABLE_OK="
if exist "%DESTINO%\bin\lanzador_portable.bin" (
    python tools\generar_portable.py --exe "%PORTABLE_EXE%"
    if errorlevel 1 (
        echo [AVISO] No se pudo generar %PORTABLE_EXE% ^(ver arriba^).
    ) else (
        set "PORTABLE_OK=1"
    )
) else (
    echo [AVISO] Sin el lanzador ^(csc.exe^) no hay portable de un solo .exe; queda la carpeta.
    if exist "%PORTABLE_EXE%" del /F /Q "%PORTABLE_EXE%"
    if exist "%PORTABLE_EXE%.sha256" del /F /Q "%PORTABLE_EXE%.sha256"
)

REM .zip para la Release de GitHub (opcional, pregunta): el portable en carpeta SIN las
REM DLL de Dahua (no se pueden repartir; el verificador baja el NetSDK oficial al abrirse)
REM y sin cifrar los informes con tu clave. Tambien antes de devolver los datos de uso.
set "RELEASE_DIR=dist\Release"
set "RELEASE_OK="
echo.
choice /C SN /N /M "Preparar tambien el .zip para la Release de GitHub (sin las DLL de Dahua)? [S/N]: "
if errorlevel 2 goto fin_release
python tools\generar_portable.py --release "%RELEASE_DIR%"
if errorlevel 1 (
    echo [AVISO] No se pudo generar el .zip de la Release ^(ver arriba^).
) else (
    set "RELEASE_OK=1"
)
:fin_release

call :restaurar_datos

echo.
echo ============================================================
echo  Listo: %cd%\%DESTINO%
echo.
if defined PORTABLE_OK (
    echo  Portable de un solo archivo: %PORTABLE_EXE% ^(copialo al USB^)
    echo    ^(su huella SHA-256 al lado: %PORTABLE_EXE%.sha256^)
) else (
    echo  Portable de un solo archivo: NO generado ^(ver los avisos de arriba^)
)
echo  Programa en carpeta: %DESTINO%\verificador\VerificadorDahua.exe
if defined RELEASE_OK echo  Release de GitHub: el .zip, el .exe de un solo archivo y sus .sha256 en %RELEASE_DIR% ^(sin nada de Dahua^)
echo.
echo  Otros formatos del portable (carpeta o .zip): python tools\generar_portable.py
echo  bin\lanzador_portable.bin NO es un programa: es la pieza del portable de un solo .exe.
echo ============================================================
endlocal
exit /b 0

:restaurar_datos
REM Devuelve los datos de uso apartados al principio a su sitio en %DESTINO%.
if not exist "%CONSERVA%" exit /b 0
for %%D in (%DATOS_USO%) do if exist "%CONSERVA%\%%~D" (
    robocopy "%CONSERVA%\%%~D" "%DESTINO%\%%~D" /E /MOVE /NFL /NDL /NJH /NJS /NP >nul
    if errorlevel 8 echo [AVISO] No se pudo devolver %CONSERVA%\%%~D a %DESTINO%\%%~D: sigue en %CONSERVA%.
)
rd "%CONSERVA%\verificador" >nul 2>&1
rd "%CONSERVA%" >nul 2>&1
if exist "%CONSERVA%" (
    echo [AVISO] Quedan datos en %CONSERVA%: revisalos y devuelvelos a mano.
) else (
    echo [i] Datos de uso ^(reportes, datos_pc, logs^) devueltos a su sitio.
)
exit /b 0
