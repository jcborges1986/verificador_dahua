"""Marca zonas de las capturas con un recuadro rojo y un círculo numerado, para el manual.

    python docs\\manual\\anotar.py <carpeta de trabajo>

Lee <carpeta>\\img (lo que deja capturas.py, con zonas.json) y escribe <carpeta>\\anotadas,
que es lo que usa manual.html. Lo usa generar.ps1."""
import json
import os
import shutil
import sys

from PIL import Image, ImageDraw, ImageFont

AQUI = os.path.dirname(os.path.abspath(__file__))
BASE = sys.argv[1]
IMG, SAL = os.path.join(BASE, "img"), os.path.join(BASE, "anotadas")
os.makedirs(SAL, exist_ok=True)
Z = json.load(open(os.path.join(IMG, "zonas.json"), encoding="utf-8"))
ROJO = (217, 48, 37)
FUENTE = ImageFont.truetype(r"C:\Windows\Fonts\segoeuib.ttf", 15)


def union(*cajas):
    x0 = min(c[0] for c in cajas)
    y0 = min(c[1] for c in cajas)
    x1 = max(c[0] + c[2] for c in cajas)
    y1 = max(c[1] + c[3] for c in cajas)
    return [x0, y0, x1 - x0, y1 - y0]


def anotar(origen, destino, marcas, recorte=None):
    """marcas: [(etiqueta, caja, posición del círculo: 'ni','nd','si','sd','i','d')]"""
    im = Image.open(os.path.join(IMG, origen)).convert("RGB")
    d = ImageDraw.Draw(im)
    r = 12
    for etiqueta, (x, y, w, h), donde in marcas:
        d.rectangle([x - 2, y - 2, x + w + 1, y + h + 1], outline=ROJO, width=3)
        cx, cy = {"ni": (x - 2, y - 2), "nd": (x + w + 1, y - 2), "si": (x - 2, y + h + 1),
                  "sd": (x + w + 1, y + h + 1), "i": (x - 2, y + h // 2),
                  "d": (x + w + 1, y + h // 2)}[donde]
        cx = min(max(cx, r + 1), im.width - r - 2)
        cy = min(max(cy, r + 1), im.height - r - 2)
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=ROJO, outline="white", width=2)
        d.text((cx, cy), str(etiqueta), fill="white", font=FUENTE, anchor="mm")
    if recorte:
        im = im.crop(recorte)
    im.save(os.path.join(SAL, destino))


z1, z2, z3 = Z["01_inicio_red"], Z["02_resultados_red"], Z["03_por_serie"]
z4, zi = Z["04_trabajando"], Z["07_por_ip"]
ancho, alto = Image.open(os.path.join(IMG, "02_resultados_red.png")).size
izquierda = union(z2["modo_serie"], z2["modo_red"], z2["completa"])
izquierda = [izquierda[0] - 8, izquierda[1] - 8, izquierda[2] + 16, izquierda[3] + 16]
panel = (0, 50, 330, alto - 30)      # el panel izquierdo, sin la barra de abajo


def datos(z):
    """Técnico, cliente, sitio y «Entregar a»: un solo recuadro."""
    return union(z["tecnico"], z["cliente"], z["sitio"], z["entregar"])


# 1. Las partes de la ventana
anotar("02_resultados_red.png", "partes.png", [
    ("A", [4, 4, ancho - 8, 40], "si"),
    ("B", izquierda, "nd"),
    ("C", z2["tarjetas"], "ni"),
    ("D", union(z2["buscar"], z2["exportar"], z2["tabla"]), "ni"),
    ("E", z2["detalle"], "ni"),
    ("F", union(z2["progreso"], z2["registro_btn"]), "ni"),
])
# 2. Botones de la barra superior (recorte de la barra azul), de izquierda a derecha
anotar("01_inicio_red.png", "cabecera.png", [
    (1, z1["estado"], "si"), (2, z1["instalar"], "si"), (3, z1["actualizar"], "si"),
    (4, z1["resultados"], "si"), (5, z1["ayuda"], "si"), (6, z1["acerca"], "si"),
    (7, z1["idioma"], "si"),
], recorte=(0, 0, ancho, 70))
# 3. Red local (las casillas, tan anchas como el panel: el círculo no tapa el texto)
for k in ("web", "nube"):
    z1[k] = [z1[k][0], z1[k][1], z1["red"][0] + z1["red"][2] - z1[k][0], z1[k][3]]
anotar("01_inicio_red.png", "red_local.png", [
    (1, z1["modo_red"], "nd"), (2, z1["red"], "d"), (3, z1["web"], "d"), (4, z1["nube"], "d"),
    (5, datos(z1), "d"), (6, z1["autorizo"], "d"), (7, z1["revisar"], "d"),
    (8, z1["completa"], "d"),
], recorte=panel)
# 4. Resultados
anotar("02_resultados_red.png", "resultados.png", [
    (1, z2["tarjetas"], "ni"), (2, z2["buscar"], "ni"), (3, z2["exportar"], "ni"),
    (4, z2["tabla"], "ni"), (5, z2["detalle"], "ni"),
    (6, z2["det_completa"], "nd"), (7, z2["det_copiar"], "nd"), (8, z2["det_csv"], "nd"),
], recorte=(310, 50, ancho, alto - 30))
# 5. Por número de serie
anotar("03_por_serie.png", "por_serie.png", [
    (1, z3["modo_serie"], "ni"), (2, z3["series"], "d"), (3, z3["cargar"], "d"),
    (4, datos(z3), "d"), (5, z3["autorizo"], "d"), (6, z3["comprobar"], "d"),
    (7, z3["tabla"], "ni"), (8, z3["detalle"], "ni"), (9, z3["revisar_ip"], "nd"),
])
# 6. Por IP o dominio
for k in ("nube", "tipicos"):
    zi[k] = [zi[k][0], zi[k][1], zi["ips"][0] + zi["ips"][2] - zi[k][0], zi[k][3]]
anotar("07_por_ip.png", "por_ip.png", [
    (1, zi["modo_ip"], "ni"), (2, zi["ips"], "d"), (3, zi["nube"], "i"),
    (4, zi["tipicos"], "i"), (5, datos(zi), "d"), (6, zi["autorizo"], "d"),
    (7, zi["comprobar"], "d"), (8, zi["tabla"], "ni"), (9, zi["detalle"], "ni"),
])
# 7. Trabajando: registro, barra y avance
anotar("04_trabajando.png", "trabajando.png", [
    (1, z4["progreso"], "nd"), (2, z4["pie"], "ni"), (3, z4["registro_btn"], "ni"),
    (4, z4["registro"], "ni"),
], recorte=(0, 250, ancho, alto))
for nombre in ("05_auditoria_completa.png", "06_acerca_de.png", "02_resultados_red.png"):
    shutil.copy(os.path.join(IMG, nombre), os.path.join(SAL, nombre))
# El aviso «Preparando…» del .exe de un solo archivo (sale del lanzador: no se puede
# capturar desde el código; va en el repositorio).
shutil.copy(os.path.join(AQUI, "preparando.png"), os.path.join(SAL, "preparando.png"))
print("ok", sorted(os.listdir(SAL)))
