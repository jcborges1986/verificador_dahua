"""docx_a_pdf.py - El PDF de los informes sin Microsoft Word.

El verificador arma los informes en Word (.docx, con python-docx) y los pasa a PDF con el
Word instalado. En una PC sin Office eso no se puede, así que este módulo dibuja el mismo
.docx en un PDF con fpdf2 (que ya va dentro del programa), sin nada instalado:

    import docx_a_pdf
    docx_a_pdf.convertir("Informe.docx")            # -> "Informe.pdf" o None

Entiende lo que usan los informes del verificador: estilos (Normal, títulos, «List
Bullet»), negrita, cursiva, subrayado, tamaño y color de letra, alineación, sangrías,
espacios antes y después, saltos de línea y de página, «mantener con el siguiente»,
tablas (también una dentro de otra) con anchos de columna, sombreado y bordes, imágenes,
enlaces, casillas ☐ (controles de contenido), encabezado y pie con «Página X de Y» y la
marca de agua en diagonal de las copias numeradas.

Letra: Calibri de Windows (la del informe) o, si no está, Arial; los símbolos que no
tenga (☐, ✔, ⚠...) salen de Segoe UI Symbol. En Linux (pruebas) usa Carlito o DejaVu.
No es Word: el resultado se parece mucho, pero no es idéntico (sin partición de palabras
ni ajuste automático de columnas según su contenido).
"""
# Copyright (C) 2026 Juan Borges. Licencia GPL-3.0 (ver LICENSE).
import io
import logging
import os
import re

log = logging.getLogger(__name__)

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
_V = "{urn:schemas-microsoft-com:vml}"
_MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"

_EMU_PT = 12700.0      # EMU (imágenes) por punto
_ALTO_LINEA = 1.22     # alto de línea de Calibri/Arial, en veces el tamaño de letra
_ASCENSO = 0.95        # de la parte de arriba de la línea a la base del texto


# ---------------------------------------------------------------- fuentes

_FAMILIAS = (
    ("calibri.ttf", "calibrib.ttf", "calibrii.ttf", "calibriz.ttf"),
    ("Carlito-Regular.ttf", "Carlito-Bold.ttf", "Carlito-Italic.ttf", "Carlito-BoldItalic.ttf"),
    ("arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf"),
    ("LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf", "LiberationSans-Italic.ttf",
     "LiberationSans-BoldItalic.ttf"),
    ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf",
     "DejaVuSans-BoldOblique.ttf"),
)
# Para los caracteres que la letra principal no tiene (casillas, marcas, flechas...).
_RESPALDO = ("seguisym.ttf", "segoeui.ttf", "arial.ttf", "DejaVuSans.ttf", "msyh.ttf")


def _carpetas_fuentes():
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows"
    carpetas = [os.path.join(windir, "Fonts")]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        carpetas.append(os.path.join(local, "Microsoft", "Windows", "Fonts"))
    for base in ("/usr/share/fonts", "/usr/local/share/fonts", os.path.expanduser("~/.fonts"),
                 "/Library/Fonts", "/System/Library/Fonts"):
        if os.path.isdir(base):
            for raiz, _dirs, _archivos in os.walk(base):
                carpetas.append(raiz)
    return [c for c in carpetas if os.path.isdir(c)]


def _buscar_fuente(nombre, carpetas, indice):
    clave = nombre.lower()
    for carpeta in carpetas:
        ruta = indice.get((carpeta, clave))
        if ruta:
            return ruta
    return None


def _fuentes():
    """(rutas normal/negrita/cursiva/negrita-cursiva, [rutas de respaldo])."""
    carpetas = _carpetas_fuentes()
    indice = {}
    for carpeta in carpetas:
        try:
            for archivo in os.listdir(carpeta):
                indice.setdefault((carpeta, archivo.lower()), os.path.join(carpeta, archivo))
        except OSError:
            continue
    principal = None
    for familia in _FAMILIAS:
        rutas = [_buscar_fuente(n, carpetas, indice) for n in familia]
        if rutas[0]:
            principal = [r or rutas[0] for r in rutas]
            break
    if not principal:
        raise RuntimeError("No hay ninguna fuente TrueType (Calibri, Arial o DejaVu) en esta PC")
    respaldo = []
    for nombre in _RESPALDO:
        ruta = _buscar_fuente(nombre, carpetas, indice)
        if ruta and ruta not in respaldo and ruta != principal[0]:
            respaldo.append(ruta)
    return principal, respaldo


# ---------------------------------------------------------------- utilidades XML

def _hijo(el, nombre):
    return el.find(_W + nombre) if el is not None else None


def _val(el, atributo="val"):
    return el.get(_W + atributo) if el is not None else None


def _activo(el):
    """<w:b/>, <w:b w:val="1"/>... True; <w:b w:val="0"/> False; sin elemento None."""
    if el is None:
        return None
    return _val(el) not in ("0", "false", "off", "none")


def _num(texto, defecto=0.0):
    try:
        return float(texto)
    except (TypeError, ValueError):
        return defecto


def _color(texto):
    if not texto or texto == "auto" or not re.fullmatch(r"[0-9A-Fa-f]{6}", texto):
        return None
    return tuple(int(texto[i:i + 2], 16) for i in (0, 2, 4))


def _leer_ppr(ppr, d):
    """Propiedades de párrafo (w:pPr) sobre el dict d."""
    if ppr is None:
        return
    esp = _hijo(ppr, "spacing")
    if esp is not None:
        if _val(esp, "before") is not None:
            d["antes"] = _num(_val(esp, "before")) / 20
        if _val(esp, "after") is not None:
            d["despues"] = _num(_val(esp, "after")) / 20
        if _val(esp, "line") is not None:
            d["linea"] = (_num(_val(esp, "line")), _val(esp, "lineRule") or "auto")
    jc = _val(_hijo(ppr, "jc"))
    if jc:
        d["alin"] = {"both": "justify", "distribute": "justify", "start": "left",
                     "end": "right"}.get(jc, jc)
    ind = _hijo(ppr, "ind")
    if ind is not None:
        for atr, clave in (("left", "izq"), ("start", "izq"), ("right", "der"), ("end", "der"),
                           ("hanging", "colgante"), ("firstLine", "primera")):
            if _val(ind, atr) is not None:
                d[clave] = _num(_val(ind, atr)) / 20
        if _val(ind, "hanging") is not None:
            d["primera"] = 0.0
        elif _val(ind, "firstLine") is not None:
            d["colgante"] = 0.0
    for nombre, clave in (("keepNext", "con_siguiente"), ("pageBreakBefore", "salto_antes"),
                          ("contextualSpacing", "contextual")):
        v = _activo(_hijo(ppr, nombre))
        if v is not None:
            d[clave] = v
    num = _hijo(ppr, "numPr")
    if num is not None:
        num_id = _val(_hijo(num, "numId"))
        if num_id is not None:
            d["num"] = (num_id, int(_num(_val(_hijo(num, "ilvl")), 0)))
    bordes = _hijo(ppr, "pBdr")
    if bordes is not None:
        abajo = _hijo(bordes, "bottom")
        if abajo is not None and _val(abajo) not in ("nil", "none"):
            d["borde_abajo"] = (_num(_val(abajo, "sz"), 4) / 8,
                                _color(_val(abajo, "color")) or (0, 0, 0),
                                _num(_val(abajo, "space"), 1))
    sombra = _hijo(ppr, "shd")
    if sombra is not None and _color(_val(sombra, "fill")):
        d["fondo"] = _color(_val(sombra, "fill"))


def _leer_rpr(rpr, d):
    """Propiedades de texto (w:rPr) sobre el dict d."""
    if rpr is None:
        return
    for nombre, clave in (("b", "negrita"), ("i", "cursiva"), ("strike", "tachado"),
                          ("caps", "mayus"), ("vanish", "oculto")):
        v = _activo(_hijo(rpr, nombre))
        if v is not None:
            d[clave] = v
    sz = _val(_hijo(rpr, "sz"))
    if sz:
        d["tam"] = _num(sz, 22) / 2
    color = _color(_val(_hijo(rpr, "color")))
    if color:
        d["color"] = color
    u = _hijo(rpr, "u")
    if u is not None:
        d["subrayado"] = _val(u) not in ("none", "0")
    resaltado = _val(_hijo(rpr, "highlight"))
    if resaltado:
        d["fondo"] = {"yellow": (255, 255, 0), "green": (0, 255, 0), "cyan": (0, 255, 255),
                      "red": (255, 0, 0), "lightGray": (211, 211, 211)}.get(resaltado)
    sombra = _hijo(rpr, "shd")
    if sombra is not None and _color(_val(sombra, "fill")):
        d["fondo"] = _color(_val(sombra, "fill"))
    va = _val(_hijo(rpr, "vertAlign"))
    if va:
        d["vert"] = va


# ---------------------------------------------------------------- el conversor

class _Bloque:
    """Algo que va de arriba abajo en la página: una línea de párrafo o una fila de tabla.
    cortes: alturas (desde arriba) donde se puede partir si no entra en una página."""
    __slots__ = ("alto", "dibujar", "antes", "despues", "con_siguiente", "salto_antes", "cortes",
                 "_estilo", "linea_corte")

    def __init__(self, alto, dibujar, antes=0.0, despues=0.0, con_siguiente=False,
                 salto_antes=False, cortes=None):
        self.alto = alto
        self.dibujar = dibujar
        self.antes = antes
        self.despues = despues
        self.con_siguiente = con_siguiente
        self.salto_antes = salto_antes
        self.cortes = cortes or []
        self._estilo = None    # (estilo del párrafo, espaciado contextual)
        self.linea_corte = None  # fila partida entre páginas: (x0, x1, grosor, color)


class _Conversor:
    def __init__(self, documento, pdf_cls):
        self.doc = documento
        self.parte = documento.part
        self.pdf = pdf_cls(unit="pt", format="A4")
        self.pdf.set_auto_page_break(False)
        self.pdf.set_margins(0, 0, 0)
        self.pdf.c_margin = 0
        principal, respaldo = _fuentes()
        for estilo, ruta in zip(("", "B", "I", "BI"), principal):
            self.pdf.add_font("cuerpo", estilo, ruta)
        self.respaldo = []
        for i, ruta in enumerate(respaldo):
            try:
                self.pdf.add_font(f"resp{i}", "", ruta)
                self.respaldo.append(f"resp{i}")
            except Exception:  # fuente que fpdf2 no entiende: se salta
                log.debug("Fuente de respaldo %s", ruta, exc_info=True)
        self._mapa_glifos = {}
        self._cache_trozos = {}
        self._estilos = {}
        self._indice_estilos = {}
        for st in documento.styles.element.findall(_W + "style"):
            self._indice_estilos[(st.get(_W + "type"), st.get(_W + "styleId"))] = st
        self._estilo_parrafo_def = next(
            (st.get(_W + "styleId") for (tipo, _id), st in self._indice_estilos.items()
             if tipo == "paragraph" and _activo_attr(st, "default")), "Normal")
        self._estilo_tabla_def = next(
            (st.get(_W + "styleId") for (tipo, _id), st in self._indice_estilos.items()
             if tipo == "table" and _activo_attr(st, "default")), None)
        self._numeracion = self._leer_numeracion()
        self._contadores = {}

    # ------------------------------------------------ estilos

    def _cadena_estilo(self, tipo, id_estilo):
        cadena, vistos = [], set()
        while id_estilo and id_estilo not in vistos:
            vistos.add(id_estilo)
            st = self._indice_estilos.get((tipo, id_estilo))
            if st is None:
                break
            cadena.append(st)
            id_estilo = _val(_hijo(st, "basedOn"))
        return list(reversed(cadena))

    def _estilo(self, tipo, id_estilo):
        """(propiedades de párrafo, propiedades de texto) del estilo con su herencia."""
        clave = (tipo, id_estilo)
        if clave in self._estilos:
            return self._estilos[clave]
        par, txt = {}, {}
        if tipo == "paragraph":
            defectos = self.doc.styles.element.find(_W + "docDefaults")
            if defectos is not None:
                rpr_def = defectos.find(f"{_W}rPrDefault/{_W}rPr")
                ppr_def = defectos.find(f"{_W}pPrDefault/{_W}pPr")
                _leer_rpr(rpr_def, txt)
                _leer_ppr(ppr_def, par)
        for st in self._cadena_estilo(tipo, id_estilo):
            _leer_ppr(_hijo(st, "pPr"), par)
            _leer_rpr(_hijo(st, "rPr"), txt)
        self._estilos[clave] = (par, txt)
        return par, txt

    def _leer_numeracion(self):
        try:
            raiz = self.parte.numbering_part.element
        except Exception:
            return {}
        abstractos = {}
        for ab in raiz.findall(_W + "abstractNum"):
            niveles = {}
            for lvl in ab.findall(_W + "lvl"):
                d = {}
                _leer_ppr(_hijo(lvl, "pPr"), d)
                niveles[int(_num(lvl.get(_W + "ilvl"), 0))] = {
                    "formato": _val(_hijo(lvl, "numFmt")) or "bullet",
                    "texto": _val(_hijo(lvl, "lvlText")) or "•",
                    "inicio": int(_num(_val(_hijo(lvl, "start")), 1)),
                    "izq": d.get("izq", 36.0), "colgante": d.get("colgante", 18.0)}
            abstractos[ab.get(_W + "abstractNumId")] = niveles
        numeros = {}
        for num in raiz.findall(_W + "num"):
            numeros[num.get(_W + "numId")] = abstractos.get(_val(_hijo(num, "abstractNumId")), {})
        return numeros

    # ------------------------------------------------ texto y fuentes

    def _fuente_para(self, caracter, estilo):
        clave = (caracter, estilo)
        if clave in self._mapa_glifos:
            return self._mapa_glifos[clave]
        codigo = ord(caracter)
        elegido = ("cuerpo", estilo)
        if not (caracter.isspace() or codigo in self.pdf.fonts["cuerpo" + estilo].cmap):
            for nombre in self.respaldo:
                if codigo in self.pdf.fonts[nombre].cmap:
                    elegido = (nombre, "")
                    break
        self._mapa_glifos[clave] = elegido
        return elegido

    def _trozos(self, texto, fmt):
        """[(texto, familia, estilo, ancho)] partiendo el texto según qué fuente tiene cada
        carácter."""
        estilo = ("B" if fmt.get("negrita") else "") + ("I" if fmt.get("cursiva") else "")
        tam = self._tam(fmt)
        clave = (texto, estilo, tam)
        if clave in self._cache_trozos:
            return self._cache_trozos[clave]
        partes = []
        for c in texto:
            fam = self._fuente_para(c, estilo)
            if partes and partes[-1][1] == fam:
                partes[-1][0] += c
            else:
                partes.append([c, fam])
        res = []
        for t, (familia, est) in partes:
            self.pdf.set_font(familia, est, tam)
            res.append((t, familia, est, self.pdf.get_string_width(t)))
        self._cache_trozos[clave] = res
        return res

    @staticmethod
    def _tam(fmt):
        tam = fmt.get("tam", 11.0)
        if fmt.get("vert") in ("superscript", "subscript"):
            tam *= 0.65
        return tam

    def _ancho(self, texto, fmt):
        return sum(t[3] for t in self._trozos(texto, fmt))

    def _dibujar_texto(self, pdf, x, base, texto, fmt):
        tam = self._tam(fmt)
        if fmt.get("vert") == "superscript":
            base -= fmt.get("tam", 11.0) * 0.33
        elif fmt.get("vert") == "subscript":
            base += fmt.get("tam", 11.0) * 0.12
        color = fmt.get("color") or (0, 0, 0)
        inicio = x
        for t, familia, est, ancho in self._trozos(texto, fmt):
            if fmt.get("fondo"):
                pdf.set_fill_color(*fmt["fondo"])
                pdf.rect(x, base - tam * _ASCENSO, ancho, tam * _ALTO_LINEA, style="F")
            pdf.set_font(familia, est, tam)
            pdf.set_text_color(*color)
            pdf.text(x, base, t)
            x += ancho
        if fmt.get("subrayado") or fmt.get("enlace") and fmt.get("subrayado") is not False:
            pdf.set_draw_color(*color)
            pdf.set_line_width(max(tam / 18, 0.5))
            pdf.line(inicio, base + tam * 0.12, x, base + tam * 0.12)
        if fmt.get("tachado"):
            pdf.set_draw_color(*color)
            pdf.set_line_width(max(tam / 18, 0.5))
            pdf.line(inicio, base - tam * 0.3, x, base - tam * 0.3)
        if fmt.get("enlace"):
            pdf.link(inicio, base - tam * _ASCENSO, x - inicio, tam * _ALTO_LINEA, fmt["enlace"])

    # ------------------------------------------------ contenido de un párrafo

    def _elementos_parrafo(self, p, fmt_parrafo, enlace=None):
        """Lo que hay en un párrafo, en orden: ('t', texto, fmt), ('tab', fmt), ('br',),
        ('pag',), ('img', bytes, ancho, alto), ('campo', código, fmt)."""
        salida = []
        estado = {"campo": None, "instr": "", "resultado": False}

        def recorrer(el, enlace):
            for hijo in el:
                tag = hijo.tag
                if tag == _W + "r":
                    run(hijo, enlace)
                elif tag == _W + "hyperlink":
                    destino = enlace
                    rid = hijo.get(_R + "id")
                    if rid and rid in self.parte.rels:
                        destino = self.parte.rels[rid].target_ref
                    elif hijo.get(_W + "anchor"):
                        destino = None
                    recorrer(hijo, destino)
                elif tag in (_W + "sdt",):
                    contenido = _hijo(hijo, "sdtContent")
                    if contenido is not None:
                        recorrer(contenido, enlace)
                elif tag in (_W + "smartTag", _W + "ins", _W + "customXml", _W + "fldSimple",
                             _W + "sdtContent"):
                    instr = hijo.get(_W + "instr")
                    if tag == _W + "fldSimple" and instr:
                        codigo = instr.strip().split()[0].upper() if instr.strip() else ""
                        if codigo in ("PAGE", "NUMPAGES"):
                            salida.append(("campo", codigo, dict(fmt_parrafo)))
                            continue
                    recorrer(hijo, enlace)
                elif tag == _MC + "AlternateContent":
                    alt = hijo.find(_MC + "Fallback") or hijo.find(_MC + "Choice")
                    if alt is not None:
                        recorrer(alt, enlace)

        def run(r, enlace):
            fmt = dict(fmt_parrafo)
            rpr = _hijo(r, "rPr")
            id_rst = _val(_hijo(rpr, "rStyle")) if rpr is not None else None
            if id_rst:
                _p, txt = self._estilo("character", id_rst)
                fmt.update(txt)
            _leer_rpr(rpr, fmt)
            if enlace:
                fmt["enlace"] = enlace
                fmt.setdefault("color", (5, 99, 193))
            if fmt.get("oculto"):
                return
            for hijo in r:
                tag = hijo.tag
                if tag == _W + "fldChar":
                    tipo = _val(hijo, "fldCharType")
                    if tipo == "begin":
                        estado.update(campo=fmt, instr="", resultado=False)
                    elif tipo == "separate":
                        estado["resultado"] = True
                        self._cerrar_campo(estado, salida)
                    elif tipo == "end":
                        if not estado["resultado"]:
                            self._cerrar_campo(estado, salida)
                        estado.update(campo=None, instr="", resultado=False)
                    continue
                if tag == _W + "instrText":
                    estado["instr"] += hijo.text or ""
                    continue
                if estado["campo"] is not None and estado["resultado"] and estado.get("hecho"):
                    continue  # resultado guardado de un campo que ya se pone
                if tag == _W + "t":
                    texto = hijo.text or ""
                    if fmt.get("mayus"):
                        texto = texto.upper()
                    if texto:
                        salida.append(("t", texto, fmt))
                elif tag == _W + "tab":
                    salida.append(("tab", fmt))
                elif tag in (_W + "br", _W + "cr"):
                    salida.append(("pag",) if _val(hijo, "type") == "page" else ("br",))
                elif tag == _W + "sym":
                    caracter = _val(hijo, "char")
                    if caracter:
                        codigo = int(caracter, 16)
                        if 0xF000 <= codigo <= 0xF0FF:
                            codigo = {0xF0B7: 0x2022, 0xF0A7: 0x25AA, 0xF0FC: 0x2714,
                                      0xF0A8: 0x2610, 0xF0FE: 0x2612}.get(codigo, codigo - 0xF000)
                        salida.append(("t", chr(codigo), fmt))
                elif tag == _W + "noBreakHyphen":
                    salida.append(("t", "\u2011", fmt))
                elif tag == _W + "softHyphen":
                    continue
                elif tag == _W + "drawing":
                    img = self._imagen(hijo)
                    if img:
                        salida.append(img)
                elif tag == _MC + "AlternateContent":
                    for d in hijo.iter(_W + "drawing"):
                        img = self._imagen(d)
                        if img:
                            salida.append(img)
                            break

        recorrer(p, enlace)
        return salida

    @staticmethod
    def _cerrar_campo(estado, salida):
        codigo = estado["instr"].strip().split()[0].upper() if estado["instr"].strip() else ""
        if codigo in ("PAGE", "NUMPAGES") and estado["campo"] is not None:
            salida.append(("campo", codigo, estado["campo"]))
            estado["hecho"] = True
        else:
            estado["hecho"] = False

    def _imagen(self, dibujo):
        extent = None
        for el in dibujo.iter(_WP + "extent"):
            extent = el
            break
        blip = None
        for el in dibujo.iter(_A + "blip"):
            blip = el
            break
        if extent is None or blip is None:
            return None
        rid = blip.get(_R + "embed")
        try:
            datos = self.parte.related_parts[rid].blob
        except (KeyError, AttributeError):
            return None
        return ("img", datos, _num(extent.get("cx")) / _EMU_PT, _num(extent.get("cy")) / _EMU_PT)

    # ------------------------------------------------ cortar en líneas

    def _formato_parrafo(self, p):
        ppr = _hijo(p, "pPr")
        id_estilo = _val(_hijo(ppr, "pStyle")) if ppr is not None else None
        id_estilo = id_estilo or self._estilo_parrafo_def
        par, txt = self._estilo("paragraph", id_estilo)
        par, txt = dict(par), dict(txt)
        _leer_ppr(ppr, par)
        par["estilo"] = id_estilo
        return par, txt

    def _vineta(self, par):
        """(texto de la viñeta o número, sangría izquierda, colgante) o None."""
        if "num" not in par:
            return None
        num_id, nivel = par["num"]
        if num_id == "0":
            return None
        niveles = self._numeracion.get(num_id) or {}
        lvl = niveles.get(nivel) or niveles.get(0)
        if not lvl:
            return ("•", par.get("izq", 36.0), par.get("colgante", 18.0))
        if lvl["formato"] == "bullet":
            texto = lvl["texto"]
            texto = "".join({"\uf0b7": "•", "\uf0a7": "▪", "\uf0d8": "➢", "\uf076": "❖",
                             "\uf0fc": "✔", "o": "◦"}.get(c, c) for c in texto) or "•"
            if any(0xF000 <= ord(c) <= 0xF0FF for c in texto):
                texto = "•"
        else:
            clave = (num_id, nivel)
            self._contadores[clave] = self._contadores.get(clave, lvl["inicio"] - 1) + 1
            n = self._contadores[clave]
            if lvl["formato"] == "lowerLetter":
                valor = chr(ord("a") + (n - 1) % 26)
            elif lvl["formato"] == "upperLetter":
                valor = chr(ord("A") + (n - 1) % 26)
            else:
                valor = str(n)
            texto = re.sub(r"%\d", valor, lvl["texto"])
        # La sangría del párrafo, si la trae; si no, la de la lista.
        return (texto, par.get("izq") or lvl["izq"], par.get("colgante") or lvl["colgante"])

    def _palabras(self, elementos):
        """Agrupa los elementos en palabras (lo que no se puede cortar) y espacios."""
        items = []   # ('pal', [(texto, fmt)...] | img, ancho) / ('esp', texto, fmt, ancho) / ...
        actual = []

        def cerrar():
            if actual:
                ancho = sum(self._ancho_frag(t, f) for t, f in actual)
                items.append(("pal", list(actual), ancho))
                actual.clear()

        for el in elementos:
            tipo = el[0]
            if tipo == "t":
                for trozo in re.findall(r"[ \u00a0]+|[^ \u00a0]+", el[1]):
                    if trozo[0] == " ":
                        cerrar()
                        items.append(("esp", trozo, el[2], self._ancho(trozo, el[2])))
                    else:
                        actual.append((trozo, el[2]))
            elif tipo == "campo":
                actual.append(("\0" + el[1], el[2]))
            elif tipo == "img":
                cerrar()
                items.append(("img", el, el[2]))
            elif tipo == "tab":
                cerrar()
                items.append(("tab", el[1]))
            elif tipo in ("br", "pag"):
                cerrar()
                items.append((tipo,))
        cerrar()
        return items

    def _ancho_frag(self, texto, fmt):
        if texto.startswith("\0"):
            return self._ancho("99", fmt)   # «Página 3 de 12»: se mide como dos cifras
        return self._ancho(texto, fmt)

    def _lineas_parrafo(self, p, ancho_total):
        """Párrafo -> (formato del párrafo, [listas de items por línea], vineta, sangrías)."""
        par, txt = self._formato_parrafo(p)
        elementos = self._elementos_parrafo(p, txt)
        vineta = self._vineta(par)
        izq = par.get("izq", 0.0)
        colgante = par.get("colgante", 0.0)
        if vineta:
            izq, colgante = vineta[1], vineta[2]
        der = par.get("der", 0.0)
        # Con viñeta, la primera línea empieza en la sangría (la viñeta va en el colgante).
        primera = 0.0 if vineta else par.get("primera", 0.0) - colgante
        items = self._palabras(elementos)
        lineas, linea, x = [], [], 0.0
        ancho_util = max(ancho_total - izq - der, 20.0)

        def disponible():
            return ancho_util - (primera if not lineas else 0.0)

        saltos = []
        for item in items:
            tipo = item[0]
            if tipo in ("br", "pag"):
                lineas.append(linea)
                saltos.append(tipo)
                linea, x = [], 0.0
                continue
            if tipo == "esp":
                linea.append(item)
                x += item[3]
                continue
            if tipo == "tab":
                paso = 36.0
                ancho_tab = paso - ((x + (primera if not lineas else 0.0)) % paso) or paso
                linea.append(("tabw", ancho_tab))
                x += ancho_tab
                continue
            ancho = item[2]
            if tipo == "pal":
                ancho = sum(self._ancho_frag(t, f) for t, f in item[1])
                item = ("pal", item[1], ancho)
            hay_texto = any(i[0] in ("pal", "img") for i in linea)
            if x + ancho > disponible() + 0.01 and hay_texto:
                while linea and linea[-1][0] == "esp":
                    linea.pop()
                lineas.append(linea)
                saltos.append(None)
                linea, x = [], 0.0
            if tipo == "pal" and ancho > disponible() + 0.01:
                # Palabra más larga que la línea (una URL, un hash): se corta por letras.
                for parte in self._partir_palabra(item[1], disponible()):
                    if linea:
                        lineas.append(linea)
                        saltos.append(None)
                    linea = [parte]
                x = linea[0][2] if linea else 0.0
                continue
            linea.append(item)
            x += ancho
        lineas.append(linea)
        saltos.append(None)
        return par, txt, lineas, saltos, vineta, izq, der, primera

    def _partir_palabra(self, frags, ancho_max):
        partes, actual, ancho = [], [], 0.0
        for texto, fmt in frags:
            buf = ""
            for c in texto:
                w = self._ancho_frag(c, fmt)
                if ancho + w > ancho_max and (actual or buf):
                    if buf:
                        actual.append((buf, fmt))
                    partes.append(("pal", actual, ancho))
                    actual, buf, ancho = [], "", 0.0
                buf += c
                ancho += w
            if buf:
                actual.append((buf, fmt))
        if actual:
            partes.append(("pal", actual, ancho))
        return partes

    def _alto_linea(self, linea, par, txt):
        # El alto lo dan las letras de la línea; la del párrafo, solo si está vacía.
        tams = []
        img = 0.0
        for item in linea:
            if item[0] == "pal":
                tams.extend(f.get("tam", 11.0) for _t, f in item[1])
            elif item[0] == "esp":
                tams.append(item[2].get("tam", 11.0))
            elif item[0] == "img":
                img = max(img, item[1][3])
        tam_max = max(tams) if tams else txt.get("tam", 11.0)
        regla = par.get("linea")
        natural = tam_max * _ALTO_LINEA
        if regla:
            valor, tipo = regla
            if tipo == "exact":
                alto = valor / 20
            elif tipo == "atLeast":
                alto = max(valor / 20, natural)
            else:
                alto = natural * valor / 240
        else:
            alto = natural
        base = tam_max * _ASCENSO
        if img:
            # La imagen se apoya en la línea base; con interlineado múltiple, Word no
            # estira el alto de la imagen.
            base = max(base, img)
            alto = max(alto, img + tam_max * (_ALTO_LINEA - _ASCENSO))
        return alto, base

    def _bloques_parrafo(self, p, ancho_total, en_celda=False):
        """Un párrafo -> [_Bloque] (uno por línea) con sus espacios y avisos de página."""
        par, txt, lineas, saltos, vineta, izq, der, primera = self._lineas_parrafo(
            p, ancho_total)
        ancho_util = max(ancho_total - izq - der, 20.0)
        alin = par.get("alin", "left")
        bloques = []
        for n, (linea, salto) in enumerate(zip(lineas, saltos)):
            alto, base = self._alto_linea(linea, par, txt)
            ancho_linea = ancho_util - (primera if n == 0 else 0.0)
            desplaz = izq + (primera if n == 0 else 0.0)
            ultima = n == len(lineas) - 1 or salto is not None
            bloques.append(_Bloque(alto, self._dibujante_linea(
                linea, alto, base, desplaz, ancho_linea, alin, ultima,
                vineta if n == 0 else None, izq, txt, par)))
            if salto == "pag" and not en_celda:
                bloques.append(_Bloque(0.0, None, salto_antes=True))
        reales = [b for b in bloques if b.dibujar is not None]
        if reales:
            reales[0].antes = par.get("antes", 0.0)
            reales[-1].despues = par.get("despues", 0.0)
            if par.get("salto_antes") and not en_celda:
                reales[0].salto_antes = True
            if par.get("con_siguiente"):
                for b in reales:
                    b.con_siguiente = True
            if par.get("borde_abajo"):
                grosor, color, espacio = par["borde_abajo"]
                ultimo = reales[-1]
                dib = ultimo.dibujar
                alto_previo = ultimo.alto

                def con_borde(pdf, x, y, pagina, dib=dib, alto_previo=alto_previo):
                    dib(pdf, x, y, pagina)
                    pdf.set_draw_color(*color)
                    pdf.set_line_width(grosor)
                    yy = y + alto_previo + espacio
                    pdf.line(x + izq, yy, x + ancho_total - der, yy)
                ultimo.dibujar = con_borde
                ultimo.alto += espacio + grosor
            if par.get("fondo"):
                for b in reales:
                    dib = b.dibujar

                    def con_fondo(pdf, x, y, pagina, dib=dib, alto=b.alto):
                        pdf.set_fill_color(*par["fondo"])
                        pdf.rect(x + izq, y, ancho_total - izq - der, alto, style="F")
                        dib(pdf, x, y, pagina)
                    b.dibujar = con_fondo
        for b in reales:
            b._estilo = (par.get("estilo"), par.get("contextual", False))
        return bloques

    def _dibujante_linea(self, linea, alto, base, desplaz, ancho_linea, alin, ultima, vineta,
                         izq, txt, par):
        ancho_contenido = 0.0
        espacios = 0
        for item in linea:
            if item[0] == "pal":
                ancho_contenido += item[2]
            elif item[0] == "img":
                ancho_contenido += item[2]
            elif item[0] == "esp":
                ancho_contenido += item[3]
                espacios += 1
            elif item[0] == "tabw":
                ancho_contenido += item[1]
        sobra = max(ancho_linea - ancho_contenido, 0.0)
        extra_esp = 0.0
        if alin == "center":
            inicio = sobra / 2
        elif alin == "right":
            inicio = sobra
        else:
            inicio = 0.0
            if alin == "justify" and not ultima and espacios:
                extra_esp = sobra / espacios

        def dibujar(pdf, x0, y0, pagina):
            yb = y0 + base
            if vineta:
                fmt_v = dict(txt)
                for item in linea:
                    if item[0] == "pal":
                        fmt_v = dict(item[1][0][1])
                        break
                fmt_v.pop("enlace", None)
                fmt_v.pop("subrayado", None)
                self._dibujar_texto(pdf, x0 + izq - vineta[2], yb, vineta[0], fmt_v)
            x = x0 + desplaz + inicio
            for item in linea:
                tipo = item[0]
                if tipo == "pal":
                    for texto, fmt in item[1]:
                        if texto.startswith("\0"):
                            texto = str(pagina[0] if texto == "\0PAGE" else pagina[1])
                        self._dibujar_texto(pdf, x, yb, texto, fmt)
                        x += self._ancho(texto, fmt)
                elif tipo == "esp":
                    fmt = item[2]
                    if fmt.get("subrayado") or fmt.get("fondo"):
                        self._dibujar_texto(pdf, x, yb, item[1], fmt)
                    x += item[3] + extra_esp
                elif tipo == "tabw":
                    x += item[1]
                elif tipo == "img":
                    _t, datos, w, h = item[1]
                    try:
                        pdf.image(io.BytesIO(datos), x, yb - h, w, h)
                    except Exception:
                        log.debug("Imagen que no se pudo poner en el PDF", exc_info=True)
                    x += w
        return dibujar

    # ------------------------------------------------ tablas

    def _props_tabla(self, tbl):
        tblpr = _hijo(tbl, "tblPr")
        id_estilo = _val(_hijo(tblpr, "tblStyle")) or self._estilo_tabla_def
        props = {"bordes": {}, "margen": {"top": 0.0, "bottom": 0.0, "left": 5.4, "right": 5.4},
                 "ind": 0.0, "alin": "left"}
        cadena = self._cadena_estilo("table", id_estilo) if id_estilo else []
        for el in [_hijo(st, "tblPr") for st in cadena] + [tblpr]:
            if el is None:
                continue
            bordes = _hijo(el, "tblBorders")
            if bordes is not None:
                for b in bordes:
                    props["bordes"][b.tag.replace(_W, "")] = b
            margen = _hijo(el, "tblCellMar")
            if margen is not None:
                for m in margen:
                    lado = {"start": "left", "end": "right"}.get(m.tag.replace(_W, ""),
                                                                   m.tag.replace(_W, ""))
                    props["margen"][lado] = _num(_val(m, "w")) / 20
            ind = _hijo(el, "tblInd")
            if ind is not None:
                props["ind"] = _num(_val(ind, "w")) / 20
            jc = _val(_hijo(el, "jc"))
            if jc:
                props["alin"] = {"start": "left", "end": "right"}.get(jc, jc)
        # Estilo de párrafo y texto del estilo de tabla (p. ej. «Table Grid» no trae).
        return props

    @staticmethod
    def _borde(el):
        """(grosor, color) o None si no hay línea."""
        if el is None or _val(el) in ("nil", "none", None):
            return None
        return (max(_num(_val(el, "sz"), 4) / 8, 0.25), _color(_val(el, "color")) or (0, 0, 0))

    def _bloques_tabla(self, tbl, ancho_disponible):
        props = self._props_tabla(tbl)
        rejilla = [_num(g.get(_W + "w")) / 20 for g in tbl.findall(f"{_W}tblGrid/{_W}gridCol")]
        filas_xml = tbl.findall(_W + "tr")
        if not rejilla:
            n = max((len(tr.findall(_W + "tc")) for tr in filas_xml), default=1) or 1
            rejilla = [ancho_disponible / n] * n
        rejilla = [g if g > 0 else 20.0 for g in rejilla]
        total = sum(rejilla)
        limite = ancho_disponible - props["ind"] + props["margen"]["left"]
        if total > limite and total > 0:
            rejilla = [g * limite / total for g in rejilla]
            total = limite
        if props["alin"] == "center":
            x_tabla = (ancho_disponible - total) / 2
        elif props["alin"] == "right":
            x_tabla = ancho_disponible - total
        else:
            # Word saca el borde izquierdo de la tabla el margen de la celda hacia fuera.
            x_tabla = props["ind"] - props["margen"]["left"]
        posiciones = [x_tabla]
        for g in rejilla:
            posiciones.append(posiciones[-1] + g)
        b = props["bordes"]
        filas = []
        # Celdas combinadas en vertical (vMerge): se dibuja el contenido en la primera.
        for i, tr in enumerate(filas_xml):
            celdas = []
            col = 0
            trpr = _hijo(tr, "trPr")
            antes = _hijo(trpr, "gridBefore") if trpr is not None else None
            col += int(_num(_val(antes), 0)) if antes is not None else 0
            alto_min = 0.0
            if trpr is not None and _hijo(trpr, "trHeight") is not None:
                alto_min = _num(_val(_hijo(trpr, "trHeight"))) / 20
            for tc in tr.findall(_W + "tc"):
                tcpr = _hijo(tc, "tcPr")
                span = int(_num(_val(_hijo(tcpr, "gridSpan")), 1)) if tcpr is not None else 1
                span = max(span, 1)
                fin = min(col + span, len(rejilla))
                x0, x1 = posiciones[col], posiciones[max(fin, col + 1) if fin > col else col + 1]
                vmerge = _hijo(tcpr, "vMerge") if tcpr is not None else None
                continua = vmerge is not None and _val(vmerge) in (None, "continue")
                margen = dict(props["margen"])
                fondo = None
                bordes_celda = {}
                valin = "top"
                if tcpr is not None:
                    sombra = _hijo(tcpr, "shd")
                    if sombra is not None:
                        fondo = _color(_val(sombra, "fill"))
                    mar = _hijo(tcpr, "tcMar")
                    if mar is not None:
                        for m in mar:
                            lado = {"start": "left", "end": "right"}.get(
                                m.tag.replace(_W, ""), m.tag.replace(_W, ""))
                            margen[lado] = _num(_val(m, "w")) / 20
                    tcb = _hijo(tcpr, "tcBorders")
                    if tcb is not None:
                        for el in tcb:
                            bordes_celda[el.tag.replace(_W, "")] = el
                    valin = _val(_hijo(tcpr, "vAlign")) or "top"
                ancho_cont = max(x1 - x0 - margen["left"] - margen["right"], 10.0)
                caja = None if continua else self._caja(tc, ancho_cont)
                celdas.append({"x0": x0, "x1": x1, "caja": caja, "margen": margen,
                               "fondo": fondo, "bordes": bordes_celda, "valin": valin,
                               "col": col, "fin": fin, "continua": continua})
                col = fin
            alto = max([alto_min] + [c["caja"][0] + c["margen"]["top"] + c["margen"]["bottom"]
                                     for c in celdas if c["caja"]])
            filas.append((celdas, alto))
        bloques = []
        n_filas = len(filas)
        for i, (celdas, alto) in enumerate(filas):
            def lado(celda, nombre, interior):
                if nombre in celda["bordes"]:
                    return self._borde(celda["bordes"][nombre])
                return self._borde(b.get(interior))

            def dibujar(pdf, x, y, pagina, celdas=celdas, alto=alto, i=i):
                for c in celdas:
                    cx0, cx1 = x + c["x0"], x + c["x1"]
                    if c["fondo"]:
                        pdf.set_fill_color(*c["fondo"])
                        pdf.rect(cx0, y, cx1 - cx0, alto, style="F")
                    if c["caja"]:
                        alto_cont, dib, _cortes = c["caja"]
                        dy = c["margen"]["top"]
                        libre = alto - alto_cont - c["margen"]["top"] - c["margen"]["bottom"]
                        if c["valin"] == "center":
                            dy += libre / 2
                        elif c["valin"] == "bottom":
                            dy += libre
                        dib(pdf, cx0 + c["margen"]["left"], y + dy, pagina)
                for c in celdas:
                    cx0, cx1 = x + c["x0"], x + c["x1"]
                    primera_col, ultima_col = c["col"] == 0, c["fin"] >= len(rejilla)
                    for nombre, interior, coords in (
                            ("top", "top" if i == 0 else "insideH", (cx0, y, cx1, y)),
                            ("bottom", "bottom" if i == n_filas - 1 else "insideH",
                             (cx0, y + alto, cx1, y + alto)),
                            ("left", "left" if primera_col else "insideV", (cx0, y, cx0, y + alto)),
                            ("right", "right" if ultima_col else "insideV",
                             (cx1, y, cx1, y + alto))):
                        if c["continua"] and nombre == "top":
                            continue
                        borde = lado(c, nombre, interior)
                        if borde:
                            pdf.set_line_width(borde[0])
                            pdf.set_draw_color(*borde[1])
                            pdf.line(*coords)
            cortes = sorted(set(self._cortes_fila(celdas, alto)))
            bloque = _Bloque(alto, dibujar, cortes=cortes)
            borde = self._borde(b.get("insideH")) or self._borde(b.get("bottom"))
            if borde:
                bloque.linea_corte = (posiciones[0], posiciones[-1]) + borde
            bloques.append(bloque)
        return bloques

    @staticmethod
    def _cortes_fila(celdas, alto):
        """Alturas donde se puede partir la fila sin cortar una línea de ninguna celda."""
        tramos = []
        for c in celdas:
            if not c["caja"]:
                continue
            _alto, _dib, cortes = c["caja"]
            arriba = c["margen"]["top"]
            prev = 0.0
            for corte in cortes:
                tramos.append((arriba + prev, arriba + corte))
                prev = corte
        candidatos = sorted({fin for _ini, fin in tramos})
        validos = [y for y in candidatos
                   if not any(ini < y - 0.01 and y + 0.01 < fin for ini, fin in tramos)]
        return validos

    def _caja(self, contenedor, ancho):
        """El contenido de una celda (párrafos y tablas) -> (alto, dibujar, cortes)."""
        bloques = self._bloques_contenido(contenedor, ancho, en_celda=True)
        colocados = []
        y = 0.0
        cortes = []
        previo = None
        for n, bl in enumerate(bloques):
            if bl.dibujar is None:
                continue
            antes = bl.antes
            if previo is not None:
                antes = self._espacio_entre(previo, bl)
            elif bl.antes:
                antes = bl.antes
            y += antes
            colocados.append((y, bl))
            y += bl.alto
            cortes.extend(y - bl.alto + c for c in bl.cortes)
            cortes.append(y)
            y += bl.despues
            previo = bl
        # El espacio de después del último párrafo de una celda sí cuenta en Word.

        def dibujar(pdf, x, y0, pagina):
            for yy, bl in colocados:
                bl.dibujar(pdf, x, y0 + yy, pagina)
        return y, dibujar, cortes

    def _espacio_entre(self, previo, actual):
        """Espacio entre dos bloques seguidos: lo de después del primero y lo de antes del
        segundo (salvo «no añadir espacio entre párrafos del mismo estilo»)."""
        info_prev, info_act = previo._estilo, actual._estilo
        if info_prev and info_act and info_prev[0] == info_act[0] and (info_prev[1] or
                                                                         info_act[1]):
            return -previo.despues   # el «después» del anterior ya se sumó: se quita
        return actual.antes

    def _bloques_contenido(self, contenedor, ancho, en_celda=False):
        bloques = []
        for el in contenedor:
            tag = el.tag
            if tag == _W + "p":
                bloques.extend(self._bloques_parrafo(el, ancho, en_celda))
            elif tag == _W + "tbl":
                bloques.extend(self._bloques_tabla(el, ancho))
            elif tag == _W + "sdt":
                contenido = _hijo(el, "sdtContent")
                if contenido is not None:
                    bloques.extend(self._bloques_contenido(contenido, ancho, en_celda))
            elif tag == _MC + "AlternateContent":
                alt = el.find(_MC + "Fallback") or el.find(_MC + "Choice")
                if alt is not None:
                    bloques.extend(self._bloques_contenido(alt, ancho, en_celda))
        return bloques

    # ------------------------------------------------ encabezado, pie y marca de agua

    def _marca_agua(self, cabecera_xml):
        for tp in cabecera_xml.iter(_V + "textpath"):
            texto = tp.get("string")
            if texto:
                forma = tp.getparent()
                relleno = _color((forma.get("fillcolor") or "").lstrip("#")) or (217, 217, 217)
                opacidad = 0.5
                for f in forma.iter(_V + "fill"):
                    opacidad = _num((f.get("opacity") or ".5").rstrip("f"), 0.5)
                    if opacidad > 1:
                        opacidad /= 65536.0
                estilo = forma.get("style") or ""
                ancho = re.search(r"width:([\d.]+)pt", estilo)
                giro = re.search(r"rotation:([-\d.]+)", estilo)
                return {"texto": texto, "color": relleno, "opacidad": opacidad,
                        "ancho": _num(ancho.group(1), 470) if ancho else 470.0,
                        "giro": _num(giro.group(1), 315) if giro else 315.0}
        return None

    def _dibujar_marca(self, pdf, marca, area):
        x0, y0, x1, y1 = area
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        ancho_1pt = self._ancho(marca["texto"], {"tam": 1.0}) or 1.0
        tam = marca["ancho"] / ancho_1pt
        fmt = {"tam": tam, "color": marca["color"]}
        w = self._ancho(marca["texto"], fmt)
        with pdf.local_context(fill_opacity=marca["opacidad"]):
            with pdf.rotation(-marca["giro"], cx, cy):
                self._dibujar_texto(pdf, cx - w / 2, cy + tam * 0.35, marca["texto"], fmt)

    # ------------------------------------------------ todo el documento

    def convertir(self, ruta_pdf):
        cuerpo = self.doc.element.body
        seccion = self.doc.sections[-1]
        ancho_pag = (seccion.page_width.pt if seccion.page_width else 595.3)
        alto_pag = (seccion.page_height.pt if seccion.page_height else 841.9)
        m_izq = seccion.left_margin.pt if seccion.left_margin is not None else 72.0
        m_der = seccion.right_margin.pt if seccion.right_margin is not None else 72.0
        m_sup = seccion.top_margin.pt if seccion.top_margin is not None else 72.0
        m_inf = seccion.bottom_margin.pt if seccion.bottom_margin is not None else 72.0
        d_cab = seccion.header_distance.pt if seccion.header_distance is not None else 35.4
        d_pie = seccion.footer_distance.pt if seccion.footer_distance is not None else 35.4
        ancho = ancho_pag - m_izq - m_der

        # Encabezado y pie (se maquetan antes para saber cuánto ocupan).
        cab_bloques, pie_bloques, marca = [], [], None
        try:
            cab_xml = seccion.header._element
            marca = self._marca_agua(cab_xml)
            cab_bloques = self._bloques_contenido(cab_xml, ancho)
            pie_xml = seccion.footer._element
            pie_bloques = self._bloques_contenido(pie_xml, ancho)
        except Exception:
            log.debug("Encabezado o pie", exc_info=True)
        alto_cab = self._apilar(cab_bloques)[0]
        alto_pie = self._apilar(pie_bloques)[0]
        arriba = max(m_sup, d_cab + alto_cab)
        abajo = alto_pag - max(m_inf, d_pie + alto_pie)

        bloques = self._bloques_contenido(cuerpo, ancho)
        paginas = self._paginar(bloques, arriba, abajo)
        total = len(paginas)
        pdf = self.pdf
        pdf.set_title(os.path.splitext(os.path.basename(ruta_pdf))[0])
        pdf.set_creator("Verificador Dahua")
        for num, colocados in enumerate(paginas, 1):
            pdf.add_page(format=(ancho_pag, alto_pag))
            pagina = (num, total)
            if marca:
                self._dibujar_marca(pdf, marca, (m_izq, m_sup, ancho_pag - m_der,
                                                 alto_pag - m_inf))
            alto_c, dib_c = self._apilar(cab_bloques)
            dib_c(pdf, m_izq, d_cab, pagina)
            alto_p, dib_p = self._apilar(pie_bloques)
            dib_p(pdf, m_izq, alto_pag - d_pie - alto_p, pagina)
            for y, bloque, recorte in colocados:
                if recorte:
                    desde, hasta = recorte
                    # local_context: al salir del recorte (q ... Q del PDF), fpdf2 vuelve
                    # a la letra y los colores de antes, igual que el PDF.
                    with pdf.local_context(), pdf.rect_clip(0, y, ancho_pag, hasta - desde):
                        bloque.dibujar(pdf, m_izq, y - desde, pagina)
                    if bloque.linea_corte:   # el borde donde se partió la fila
                        x0, x1, grosor, color = bloque.linea_corte
                        pdf.set_line_width(grosor)
                        pdf.set_draw_color(*color)
                        for yy, hace_falta in ((y, desde > 0),
                                               (y + hasta - desde, hasta < bloque.alto)):
                            if hace_falta:
                                pdf.line(m_izq + x0, yy, m_izq + x1, yy)
                else:
                    bloque.dibujar(pdf, m_izq, y, pagina)
        if not paginas:
            pdf.add_page(format=(ancho_pag, alto_pag))
        pdf.output(ruta_pdf)
        return ruta_pdf

    def _apilar(self, bloques):
        colocados, y, previo = [], 0.0, None
        for bl in bloques:
            if bl.dibujar is None:
                continue
            y += self._espacio_entre(previo, bl) if previo is not None else bl.antes
            colocados.append((y, bl))
            y += bl.alto + bl.despues
            previo = bl
        if previo is not None:
            y -= previo.despues

        def dibujar(pdf, x, y0, pagina):
            for yy, bl in colocados:
                bl.dibujar(pdf, x, y0 + yy, pagina)
        return y, dibujar

    def _paginar(self, bloques, arriba, abajo):
        """[[(y, bloque, recorte|None)] por página]."""
        paginas = [[]]
        y = arriba
        previo = None
        alto_util = abajo - arriba
        saltado = False
        i = 0
        while i < len(bloques):
            bl = bloques[i]
            if bl.dibujar is None:          # salto de página
                if bl.salto_antes and paginas[-1]:
                    paginas.append([])
                    y, previo = arriba, None
                    saltado = True
                i += 1
                continue
            forzado = False
            if bl.salto_antes and paginas[-1]:
                paginas.append([])
                y, previo = arriba, None
                forzado = True
            # Arriba de la página no se deja el espacio de antes, salvo tras un salto de
            # página puesto a mano (como hace Word).
            antes = (self._espacio_entre(previo, bl) if previo is not None else bl.antes) \
                if y > arriba or forzado or saltado else 0.0
            saltado = False
            # «Mantener con el siguiente»: el título no se queda solo al pie de la página.
            if bl.con_siguiente and y > arriba:
                grupo = antes + bl.alto + bl.despues
                j = i + 1
                while j < len(bloques):
                    sig = bloques[j]
                    if sig.dibujar is None:
                        break
                    grupo += sig.antes + sig.alto
                    if not sig.con_siguiente:
                        break
                    grupo += sig.despues
                    j += 1
                if y + grupo > abajo and grupo <= alto_util:
                    paginas.append([])
                    y, previo, antes = arriba, None, 0.0
            if y + antes + bl.alto > abajo + 0.01 and y > arriba:
                # Una fila de tabla se parte entre dos páginas, como en Word, si cabe al
                # menos una línea; un párrafo o una fila sin sitio pasa a la siguiente.
                cabe = abajo - y - antes
                if not any(0.01 < c <= cabe + 0.01 and c < bl.alto - 0.01 for c in bl.cortes):
                    paginas.append([])
                    y, previo, antes = arriba, None, 0.0
            y += antes
            if bl.alto > abajo - y + 0.01:
                # Se parte donde no corte ninguna línea y cada trozo se dibuja recortado
                # (si una sola línea no cabe en una página, se corta por donde toque).
                desde = 0.0
                while True:
                    cabe = abajo - y
                    if bl.alto - desde <= cabe + 0.01:
                        hasta = bl.alto
                    else:
                        hasta = max((c for c in bl.cortes
                                     if desde + 0.01 < c <= desde + cabe + 0.01),
                                    default=desde + cabe)
                    paginas[-1].append((y, bl, (desde, hasta)))
                    if hasta >= bl.alto:
                        y += hasta - desde
                        break
                    desde = hasta
                    paginas.append([])
                    y = arriba
            else:
                paginas[-1].append((y, bl, None))
                y += bl.alto
            y += bl.despues
            previo = bl
            i += 1
        while paginas and not paginas[-1] and len(paginas) > 1:
            paginas.pop()
        return paginas


def _activo_attr(el, nombre):
    return el.get(_W + nombre) in ("1", "true", "on")


def convertir(ruta_docx, ruta_pdf=None):
    """Pasa el .docx a PDF sin Word. Devuelve la ruta del PDF o None si no se pudo."""
    ruta_pdf = ruta_pdf or os.path.splitext(ruta_docx)[0] + ".pdf"
    try:
        import docx
        from fpdf import FPDF
    except ImportError:
        log.debug("Falta python-docx o fpdf2 para el PDF sin Word", exc_info=True)
        return None
    temporal = ruta_pdf + ".tmp"
    try:
        documento = docx.Document(ruta_docx)
        _Conversor(documento, FPDF).convertir(temporal)
        os.replace(temporal, ruta_pdf)
    except Exception:
        log.debug("PDF sin Word de %s", ruta_docx, exc_info=True)
        try:
            os.remove(temporal)
        except OSError:
            pass
        return None
    return ruta_pdf


if __name__ == "__main__":
    import sys
    for ruta in sys.argv[1:]:
        print(convertir(ruta) or f"No se pudo: {ruta}")
