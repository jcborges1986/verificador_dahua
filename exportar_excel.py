"""Exportar tablas del visor a Excel (.xlsx) con openpyxl: cabecera fija, filtros
y anchos de columna ajustados. Una hoja por tabla."""
import os
import re
from datetime import date, datetime

_AZUL = "1F4E79"


def _nombre_hoja(nombre, usados):
    limpio = "".join(c for c in str(nombre) if c not in '[]:*?/\\')[:31] or "Hoja"
    base, n = limpio, 2
    while limpio in usados:
        limpio = f"{base[:28]} {n}"
        n += 1
    usados.add(limpio)
    return limpio


def celda_csv(valor):
    """Un valor para un CSV que se abrirá en Excel: si empieza por = + - @ (o un
    tabulador/retorno), Excel lo tomaría como fórmula (=HYPERLINK, =cmd|...), y lo
    que contesta un equipo de la red no es de fiar. Se le antepone ' para que quede
    como texto. Los números con signo (-12.5, +34) y un «-» suelto se dejan como
    están: no son fórmulas y así siguen sumando en Excel. Aplicarla dos veces no
    cambia nada (lo que empieza por ' ya es texto)."""
    if valor is None:
        return ""
    texto = str(valor)
    if texto[:1] in ("=", "@", "\t", "\r"):
        return "'" + texto
    if texto[:1] in ("+", "-") and texto not in ("+", "-") and \
            not re.fullmatch(r"[+-]\d+(?:[.,]\d+)?", texto):
        return "'" + texto
    return texto


def celdas_csv(fila):
    """celda_csv en cada valor de una fila (lista) o de un dict (DictWriter)."""
    if isinstance(fila, dict):
        return {k: celda_csv(v) for k, v in fila.items()}
    return [celda_csv(v) for v in fila]


def _valor(v):
    """Números como número (para sumar en Excel); fechas como fecha."""
    if isinstance(v, (int, float, datetime, date)) or v is None:
        return v
    t = str(v)
    if len(t) > 1 and t.startswith("0") and not t.startswith("0."):
        return t  # p. ej. una matrícula o un código con ceros delante
    try:
        if t.strip() and t.strip().lstrip("-").replace(".", "", 1).isdigit():
            return float(t) if "." in t else int(t)
    except ValueError:
        pass
    return t


def guardar(ruta, hojas, titulo=None):
    """hojas: [(nombre, [cabeceras], [filas])]. Devuelve la ruta."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    libro = Workbook()
    libro.remove(libro.active)
    usados = set()
    for nombre, cabeceras, filas in hojas:
        h = libro.create_sheet(_nombre_hoja(nombre, usados))
        fila0 = 1
        if titulo:
            h.cell(row=1, column=1, value=titulo).font = Font(bold=True, size=12, color=_AZUL)
            fila0 = 3
        for c, texto in enumerate(cabeceras, 1):
            celda = h.cell(row=fila0, column=c, value=texto)
            celda.font = Font(bold=True, color="FFFFFF")
            celda.fill = PatternFill("solid", fgColor=_AZUL)
            celda.alignment = Alignment(vertical="center")
        anchos = [len(str(c)) for c in cabeceras]
        for r, fila in enumerate(filas, fila0 + 1):
            for c, v in enumerate(fila, 1):
                celda = h.cell(row=r, column=c, value=_valor(v))
                if isinstance(celda.value, str) and celda.value.startswith("="):
                    # openpyxl guarda «=...» como fórmula: un texto que viene de un equipo
                    # (nombre, matrícula, evento) no debe ejecutarse al abrir el Excel.
                    celda.data_type = "s"
                if isinstance(celda.value, datetime):
                    celda.number_format = "dd/mm/yyyy hh:mm:ss"
                if c <= len(anchos):
                    anchos[c - 1] = max(anchos[c - 1], min(60, len(str(v if v is not None else ""))))
        for c, ancho in enumerate(anchos, 1):
            h.column_dimensions[get_column_letter(c)].width = max(8, ancho + 2)
        h.freeze_panes = h.cell(row=fila0 + 1, column=1)
        if cabeceras:
            h.auto_filter.ref = (f"A{fila0}:{get_column_letter(len(cabeceras))}"
                                 f"{fila0 + max(1, len(filas))}")
    if not libro.sheetnames:
        libro.create_sheet("Vacío")
    os.makedirs(os.path.dirname(os.path.abspath(ruta)), exist_ok=True)
    libro.save(ruta)
    return ruta


def desde_treeview(arbol, iids=None):
    """(cabeceras, filas) de lo que se ve en un ttk.Treeview (o de esas filas)."""
    columnas = arbol["columns"]
    cabeceras = [arbol.heading(c, "text") for c in columnas]
    filas = [list(arbol.item(i, "values")) for i in (iids or arbol.get_children())]
    return cabeceras, filas


def abrir(ruta):
    try:
        os.startfile(ruta)  # solo Windows
    except (AttributeError, OSError):
        pass
