@echo off
REM ============================================================
REM  build.bat - Compila el Verificador Dahua (VerificadorDahua.exe)
REM
REM  Uso: doble clic, o desde cmd:  build.bat
REM  Necesita: Python 3.12+ con requirements.txt instalado, el paquete NetSDK oficial
REM  de Dahua (NetSDK-...-py3-none-win_amd64.whl, ver README) y PyInstaller.
REM
REM  Deja en dist\VerificadorDahua:
REM    verificador\VerificadorDahua.exe (+ _internal, dll y licencias)
REM    bin\lanzador_portable.bin   (pieza del portable en un solo .exe; con csc.exe;
REM                                  NO se abre: generar_portable.py le pega el portable)
REM    bin\dh-fwd.exe              (si lo pusiste en bin\: ver terceros\dh-fwd\LEEME.md)
REM    cve_dahua.json, licencias\, version.txt
REM  Despues, el portable (carpeta, .zip o un solo .exe):  python tools\generar_portable.py
REM ============================================================

setlocal
cd /d "%~dp0"
set "DESTINO=dist\VerificadorDahua"

echo.
echo [1/6] Preparando la compilacion...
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
if exist build rmdir /S /Q build
if exist dist_tmp_verif rmdir /S /Q dist_tmp_verif
if exist "%DESTINO%" rmdir /S /Q "%DESTINO%"
mkdir "%DESTINO%\bin"

echo.
echo [2/6] Lanzador del portable en un solo .exe (tools\lanzador_portable.cs)...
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
echo [3/6] Recorte de solo lectura y huellas internas (tools\fuente_verificador.py)...
REM Deja en build\verificador_src el netsd.py y el movimiento_lateral.py RECORTADOS (sin
REM nada que cambie equipos ni revise otros equipos de la red) y huellas_internas.py
REM (huellas de la lista de CVE y de dh-fwd.exe que van dentro, y la clave publica para
REM cifrar los informes). Si queda alguna orden que cambie un equipo, NO se compila.
set "VERIF_SRC=%~dp0build\verificador_src"
python tools\fuente_verificador.py "%VERIF_SRC%"
if errorlevel 1 (
    echo [ERROR] El recorte de solo lectura fallo ^(ver arriba^): no se compila.
    pause
    exit /b 1
)

echo.
echo [4/6] Compilando VerificadorDahua.exe con PyInstaller...
REM --exclude-module: modulos del Dahua Auditor que no existen en este repositorio; si
REM alguno apareciera, que no entre en el .exe. --optimize 2 quita docstrings y asserts.
set VERIF_DATOS=
if exist "%~dp0cve_dahua.json" set VERIF_DATOS=--add-data "%~dp0cve_dahua.json;."
if exist "%~dp0bin\dh-fwd.exe" set VERIF_DATOS=%VERIF_DATOS% --add-data "%~dp0bin\dh-fwd.exe;bin"
pyinstaller --noconfirm --optimize 2 --onedir --console --name VerificadorDahua --add-data "%~dp0textos_en.json;." --hidden-import idioma --distpath dist_tmp_verif --workpath build\verificador --specpath build --paths "%~dp0terceros\dh_p2p" --hidden-import portable --hidden-import ventana_portable --hidden-import autor --hidden-import movimiento_lateral --hidden-import tunel_37777 --hidden-import helpers --hidden-import cryptography --hidden-import xmltodict --hidden-import tkinter --hidden-import statistics --hidden-import html --hidden-import urllib.parse --hidden-import avisos --hidden-import exportar_excel --hidden-import sello_tiempo --hidden-import netsd_tipos --hidden-import netsd_diagnostico_p2p --hidden-import equipos_comunes --hidden-import ubicacion --hidden-import registro_log --hidden-import maxminddb --hidden-import maxminddb.extension --exclude-module interfaz --exclude-module visor --exclude-module visor_mosaico --exclude-module visor_salud --exclude-module visor_directo --exclude-module visor_smd --exclude-module smd_indice --exclude-module movil --exclude-module movil_auditor --exclude-module ventana_movil --exclude-module visor_busqueda_objetos --exclude-module anpr_camara --exclude-module captura_manual --exclude-module clip_directo --exclude-module conteo --exclude-module salud_alarmas --exclude-module eventos_dahua --exclude-module ventana_avance --exclude-module numpy --exclude-module cv2 --exclude-module onnxruntime --exclude-module vigilancia --paths "%~dp0." --hidden-import huellas_internas --hidden-import cifrado_informes %VERIF_DATOS% "%VERIF_SRC%\verificador.py"
if errorlevel 1 (
    echo [ERROR] PyInstaller fallo: no se compilo el Verificador Dahua.
    pause
    exit /b 1
)
robocopy dist_tmp_verif\VerificadorDahua "%DESTINO%\verificador" /MIR /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 echo [AVISO] No se pudo copiar el Verificador Dahua a %DESTINO%\verificador.
rmdir /S /Q dist_tmp_verif >nul 2>&1
REM Marca: este verificador cifra los informes (lleva la clave publica dentro).
if exist "%VERIF_SRC%\cifra_informes.txt" copy /Y "%VERIF_SRC%\cifra_informes.txt" "%DESTINO%\verificador\" >nul

echo.
echo [5/6] DLL del NetSDK oficial y licencias...
REM Su carpeta dll: SOLO las DLL del NetSDK oficial (paquete NetSDK de Python) y los
REM runtimes de Microsoft. Este repositorio no trae ninguna DLL de Dahua.
python tools\dll_verificador.py "dist\VerificadorDahua\verificador\dll"
if errorlevel 1 echo [AVISO] No se pudo armar la carpeta dll: instala el paquete NetSDK oficial de Dahua.
REM Creditos y licencias de lo que lleva el verificador (TERCEROS.txt y cada licencia):
REM las licencias MIT, BSD, Apache, MPL y PSF piden repartir su aviso con el programa.
python tools\licencias_terceros.py "dist\VerificadorDahua\verificador\licencias"
REM Avisos del software libre que llevan dentro las DLL del NetSDK de Dahua (OpenSSL, zlib,
REM boost...): el NetSDK pide repartirlos con sus DLL.
mkdir "%DESTINO%\licencias" >nul 2>&1
copy /Y "docs\licencias\NetSDK-software-libre.txt" "%DESTINO%\licencias\NetSDK-software-libre.txt" >nul
copy /Y "terceros\dh_p2p\LICENSE" "%DESTINO%\licencias\dh-p2p-LICENSE.txt" >nul

echo.
echo [6/6] Lista de CVE, dh-fwd.exe y version...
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
echo ============================================================
echo  Listo: %cd%\%DESTINO%
echo.
echo  El programa a abrir es:
echo    %cd%\%DESTINO%\verificador\VerificadorDahua.exe
echo.
echo  Para el portable (carpeta, .zip o un solo .exe para llevar en un USB):
echo    python tools\generar_portable.py
echo.
echo  bin\lanzador_portable.bin NO es un programa: es la pieza que usa
echo  generar_portable.py para el portable de un solo .exe.
echo ============================================================
endlocal
