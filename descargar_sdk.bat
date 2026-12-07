@echo off
REM Descarga el NetSDK oficial de Dahua de su web (no va en el repositorio: es software de
REM Dahua con su propia licencia), comprueba su huella SHA-256, deja sus DLL en dll\ y
REM instala el paquete NetSDK de Python. Una sola vez, antes de ejecutar o compilar.
REM Con un .zip ya descargado a mano:  descargar_sdk.bat --zip C:\ruta\al\NetSDK.zip
REM Opciones: python sdk_dahua.py --help
cd /d "%~dp0"
python sdk_dahua.py %*
if errorlevel 1 pause
