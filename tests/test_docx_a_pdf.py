"""El PDF de los informes sin Microsoft Word (docx_a_pdf) y abrir el informe al terminar."""
import os
import subprocess

import docx
import pytest
from docx.shared import Inches, Pt
from pypdf import PdfReader

import docx_a_pdf
import netsd


def _texto(ruta):
    return "\n".join(p.extract_text() or "" for p in PdfReader(ruta).pages)


def _png(ruta):
    from PIL import Image
    Image.new("RGB", (40, 30), (200, 30, 30)).save(ruta)
    return ruta


def _informe(ruta, tmp_path, filas=3):
    """Un .docx armado con las mismas piezas que los informes del verificador."""
    documento = docx.Document()
    netsd._COPIA.update(numero="2026-0001", destinatario="CLIENTE", codigo="AB12")
    try:
        netsd._preparar_estilos(documento, "Cliente de prueba")
    finally:
        netsd._COPIA.update(numero=None, destinatario=None, codigo=None)
    documento.add_heading("Resultados por equipo", level=1)
    p = documento.add_paragraph()
    p.add_run("Nivel de riesgo: ").bold = True
    r = p.add_run("ALTO — puntuación 35/100")
    r.font.size = Pt(12)
    documento.add_paragraph("Contraseña de fábrica sin cambiar", style="List Bullet")
    documento.add_paragraph("Puerto 37777 abierto en internet", style="List Bullet")
    tabla = documento.add_table(rows=1, cols=3)
    netsd._bordes_tabla(tabla)
    for celda, texto in zip(tabla.rows[0].cells, ("Comprobación", "Norma", "Sí / No")):
        celda.text = texto
        netsd._sombrear_celda(celda, netsd._GRIS_CABECERA)
    for i in range(filas):
        celdas = tabla.add_row().cells
        celdas[0].text = f"Carteles de zona videovigilada {i}"
        celdas[1].text = "LOPDGDD art. 22.4"
        netsd._agregar_casilla(celdas[2].paragraphs[0], "Sí")
        netsd._agregar_casilla(celdas[2].paragraphs[0], "No")
    documento.add_paragraph().add_run().add_picture(_png(str(tmp_path / "c.png")),
                                                    width=Inches(1))
    netsd._agregar_bloque_firma(documento, "Técnico", "Madrid")
    documento.save(ruta)
    return ruta


def test_convierte_sin_word(tmp_path):
    ruta = _informe(str(tmp_path / "Informe.docx"), tmp_path)
    pdf = docx_a_pdf.convertir(ruta)
    assert pdf == str(tmp_path / "Informe.pdf")
    texto = _texto(pdf)
    for esperado in ("Resultados por equipo", "Nivel de riesgo", "Contraseña de fábrica",
                     "Carteles de zona videovigilada 2", "LOPDGDD", "Firma del técnico",
                     "Página 1 de 1", "Copia nº 2026-0001-AB12"):
        assert esperado in texto
    assert "☐" in texto       # las casillas ☐ del informe de cumplimiento
    assert "{" not in texto         # ningún campo sin rellenar
    assert not os.path.exists(pdf + ".tmp")


def test_fila_mas_alta_que_una_pagina_se_parte(tmp_path):
    documento = docx.Document()
    tabla = documento.add_table(rows=1, cols=2)
    tabla.rows[0].cells[0].text = "Registro"
    tabla.rows[0].cells[1].text = "\n".join(f"evento {i:03d}" for i in range(150))
    ruta = str(tmp_path / "largo.docx")
    documento.save(ruta)
    pdf = docx_a_pdf.convertir(ruta)
    lector = PdfReader(pdf)
    assert len(lector.pages) >= 2
    texto = _texto(pdf)
    assert "evento 000" in texto and "evento 149" in texto


def test_muchas_filas_ocupan_varias_paginas(tmp_path):
    ruta = _informe(str(tmp_path / "Informe.docx"), tmp_path, filas=80)
    pdf = docx_a_pdf.convertir(ruta)
    paginas = PdfReader(pdf).pages
    assert len(paginas) >= 3
    ultima = paginas[-1].extract_text()
    assert f"Página {len(paginas)} de {len(paginas)}" in ultima
    assert "Carteles de zona videovigilada 79" in _texto(pdf)


def test_docx_roto_devuelve_none(tmp_path):
    ruta = tmp_path / "roto.docx"
    ruta.write_bytes(b"esto no es un docx")
    assert docx_a_pdf.convertir(str(ruta)) is None
    assert not os.path.exists(str(tmp_path / "roto.pdf"))


def test_word_a_pdf_sin_word_usa_docx_a_pdf(tmp_path, monkeypatch):
    monkeypatch.setattr(netsd, "_hay_word", lambda: False)
    monkeypatch.setattr(netsd, "_pdf_con_word",
                        lambda r: pytest.fail("no debe intentar Word si no está"))
    ruta = _informe(str(tmp_path / "Informe.docx"), tmp_path)
    assert netsd._word_a_pdf(ruta) == str(tmp_path / "Informe.pdf")


def test_word_a_pdf_si_word_falla_usa_docx_a_pdf(tmp_path, monkeypatch):
    monkeypatch.setattr(netsd, "_hay_word", lambda: True)
    monkeypatch.setattr(netsd, "_pdf_con_word", lambda r: None)
    ruta = _informe(str(tmp_path / "Informe.docx"), tmp_path)
    assert netsd._word_a_pdf(ruta) == str(tmp_path / "Informe.pdf")


def test_word_a_pdf_con_word_no_usa_el_respaldo(tmp_path, monkeypatch):
    monkeypatch.setattr(netsd, "_hay_word", lambda: True)
    monkeypatch.setattr(netsd, "_pdf_con_word", lambda r: "hecho_con_word.pdf")
    monkeypatch.setattr(docx_a_pdf, "convertir", lambda r: pytest.fail("Word ya lo hizo"))
    assert netsd._word_a_pdf("x.docx") == "hecho_con_word.pdf"


def test_informes_tarea(tmp_path):
    a, b = tmp_path / "a.pdf", tmp_path / "b.pdf"
    a.write_bytes(b"%PDF")
    b.write_bytes(b"%PDF")
    netsd.empezar_tarea_informes()
    netsd._INFORMES_TAREA.extend([str(a), str(tmp_path / "borrado.pdf"), str(b)])
    assert netsd.informes_tarea() == [str(a), str(b)]
    netsd.empezar_tarea_informes()
    assert netsd.informes_tarea() == []


def test_abrir_documento_que_no_existe():
    assert netsd.abrir_documento(None) is False
    assert netsd.abrir_documento("no_existe.pdf") is False


@pytest.mark.skipif(os.name != "nt", reason="os.startfile y Edge son de Windows")
def test_abrir_documento_sin_lector_usa_edge(tmp_path, monkeypatch):
    pdf = tmp_path / "Informe.pdf"
    pdf.write_bytes(b"%PDF")
    edge = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_bytes(b"")

    def sin_programa(_ruta):
        raise OSError(1155, "No hay ninguna aplicación asociada")
    lanzados = []
    monkeypatch.setattr(os, "startfile", sin_programa)
    monkeypatch.setattr(subprocess, "Popen", lambda args, **k: lanzados.append(args))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path))
    assert netsd.abrir_documento(str(pdf)) is True
    assert lanzados == [[str(edge), str(pdf)]]
