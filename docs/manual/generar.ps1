# Genera el manual en PDF, en español (docs\Manual_Verificador_Portable.pdf) y en inglés
# (docs\Manual_Verificador_Portable_en.pdf). build.bat los copia junto al programa y el
# botón «Ayuda» abre el del idioma de la ventana.
#
#   powershell -ExecutionPolicy Bypass -File docs\manual\generar.ps1
#
# Por cada idioma:
# 1. capturas.py: abre la ventana del verificador (en ese idioma) con datos de ejemplo
#    inventados (no se conecta a nada) y hace las capturas. Durante unos segundos no tocar
#    el ratón.
# 2. anotar.py: marca las zonas con números.
# 3. Edge sin ventana imprime manual.html (o manual_en.html) a PDF.
# Con las capturas se renuevan también las del README: las de español en docs\img y las
# de inglés en docs\img\en (README.en.md).
# Todo se hace en una carpeta temporal: las imágenes no van al repositorio (en «Acerca de»
# salen el correo y el LinkedIn del autor).
$ErrorActionPreference = "Stop"
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$raiz = Split-Path -Parent (Split-Path -Parent $aqui)
$base = Join-Path $env:TEMP "manual_verificador"
if (Test-Path $base) { Remove-Item -Recurse -Force $base }
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
          "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw "No encuentro Microsoft Edge para imprimir el PDF" }

foreach ($m in @(@{ Idioma = "es"; Html = "manual.html"; Pdf = "Manual_Verificador_Portable.pdf" },
                 @{ Idioma = "en"; Html = "manual_en.html"; Pdf = "Manual_Verificador_Portable_en.pdf" })) {
    $trabajo = Join-Path $base $m.Idioma
    New-Item -ItemType Directory -Force $trabajo | Out-Null
    python -X utf8 (Join-Path $aqui "capturas.py") (Join-Path $trabajo "img") $m.Idioma
    if ($LASTEXITCODE -ne 0) { throw "Fallaron las capturas ($($m.Idioma))" }
    python -X utf8 (Join-Path $aqui "anotar.py") $trabajo
    if ($LASTEXITCODE -ne 0) { throw "Fallaron las anotaciones ($($m.Idioma))" }
    Copy-Item (Join-Path $aqui $m.Html) $trabajo

    $pdf = Join-Path $trabajo "manual.pdf"
    $url = ([System.Uri](Join-Path $trabajo $m.Html)).AbsoluteUri
    Start-Process -FilePath $edge -Wait -WindowStyle Hidden -ArgumentList @(
        "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
        "--user-data-dir=`"$(Join-Path $trabajo 'edge')`"", "--print-to-pdf=`"$pdf`"", $url)
    if (-not (Test-Path $pdf)) { throw "Edge no genero el PDF ($($m.Idioma))" }

    # Las capturas del README: sin «Acerca de», que lleva el correo del autor
    $anotadas = Join-Path $trabajo "anotadas"
    if ($m.Idioma -eq "es") {
        $readme = "docs\img\"
        $nombres = @("ventana_red_local.png", "por_numero_de_serie.png", "por_ip.png", "registro_en_vivo.png")
    } else {
        $readme = "docs\img\en\"
        $nombres = @("network_scan.png", "by_serial.png", "by_ip.png", "live_log.png")
    }
    $origen = @("02_resultados_red.png", "por_serie.png", "por_ip.png", "trabajando.png")
    for ($i = 0; $i -lt $origen.Count; $i++) {
        Copy-Item (Join-Path $anotadas $origen[$i]) (Join-Path $raiz ($readme + $nombres[$i])) -Force
    }
    $destino = Join-Path $raiz ("docs\" + $m.Pdf)
    Copy-Item $pdf $destino -Force
    Write-Output "Manual: $destino"
}
Write-Output "Carpeta de trabajo: $base"
