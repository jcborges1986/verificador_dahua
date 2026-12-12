"""Ventana del portable (ventana_portable.py): semáforo, resumen, textos de la tabla y
del detalle, que sin AUTORIZO no se revisa la red, y que la ventana se arma."""
import ipaddress
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import movimiento_lateral as ml  # noqa: E402
import netsd  # noqa: E402
import portable  # noqa: E402
import ventana_portable as vp  # noqa: E402

KEV = {"cve": "CVE-2021-33044", "cvss": 9.8, "kev": True, "estado": "afectado",
       "corrige": "2.800.0000016.0.R"}
NORMAL = {"cve": "CVE-2022-30563", "cvss": 7.4, "kev": False, "estado": "afectado"}
POSIBLE = {"cve": "CVE-2020-9502", "cvss": 9.8, "kev": False, "estado": "posible"}


def red(**k):
    f = {"ip": "192.168.1.20", "serial": "AB12CD34EF56", "modelo": "DH-XVR5108HS",
         "firmware": "4.001", "estado_init": "Inicializado", "origen": "broadcast",
         "cve_afectado": [], "cve_posible": []}
    f.update(k)
    return f


class Semaforo(unittest.TestCase):
    def test_critico(self):
        for extra in ({"p2pwn": "VULNERABLE"}, {"rtsp_sin_clave": "SÍ"}, {"telnet": "ABIERTO"},
                      {"estado_init": "SIN INICIALIZAR (de fábrica)"},
                      {"cve_afectado": [KEV]}):
            self.assertEqual(portable.nivel(red(**extra)), portable.CRITICO, extra)

    def test_aviso_y_bien(self):
        self.assertEqual(portable.nivel(red(cve_afectado=[NORMAL])), portable.AVISO)
        self.assertEqual(portable.nivel(red(cve_posible=[POSIBLE])), portable.AVISO)
        self.assertEqual(portable.nivel(red(firmware="")), portable.AVISO)
        self.assertEqual(portable.nivel(red(p2pwn="no vulnerable")), portable.BIEN)

    def test_por_serie(self):
        f = portable.fila_de_serial({"sn": "AB12CD34EF56", "estado": "fuera_de_linea",
                                     "detalle": "ninguna de las dos nubes lo ve"})
        self.assertEqual(portable.nivel(f), portable.SIN_DATOS)
        self.assertIn("ninguna de las dos nubes", portable.hallazgos(f)[0])
        f = portable.fila_de_serial({"sn": "X1", "estado": "en_linea", "p2pwn": "no vulnerable"})
        self.assertEqual(portable.nivel(f), portable.BIEN)
        self.assertEqual(portable.hallazgos(f), [])   # sin "sin firmware": es lo normal
        f = portable.fila_de_serial({"sn": "X1", "estado": "en_linea", "p2pwn": "VULNERABLE"})
        self.assertEqual(portable.nivel(f), portable.CRITICO)

    def test_resumen(self):
        c = portable.resumen([red(p2pwn="VULNERABLE"), red(cve_afectado=[NORMAL]),
                              red(p2pwn="no vulnerable"), red(p2pwn="no vulnerable")])
        self.assertEqual(c, {"total": 4, "critico": 1, "aviso": 1, "bien": 2, "sin_datos": 0})


class Textos(unittest.TestCase):
    def test_cve(self):
        self.assertEqual(vp.texto_cve(red(cve_afectado=[KEV, NORMAL], cve_posible=[POSIBLE])),
                         "2 (1 KEV) +1?")
        self.assertEqual(vp.texto_cve(red()), "0")
        self.assertEqual(vp.texto_cve(red(firmware="")), "?")
        self.assertEqual(vp.texto_cve(portable.fila_de_serial({"sn": "X"})), "—")

    def test_fila(self):
        v = vp.valores_fila(red(p2pwn="VULNERABLE", rtsp_sin_clave="no", telnet=""))
        self.assertEqual(len(v), len(vp.COLUMNAS))
        self.assertEqual(v[1:3], ("192.168.1.20", "AB12CD34EF56"))
        self.assertEqual(v[6:], ("SÍ", "no", "—"))
        import idioma
        with mock.patch.object(idioma, "es_ingles", return_value=True):
            self.assertEqual(vp.valores_fila(red(p2pwn="VULNERABLE"))[6], "YES")

    def test_detalle(self):
        lineas = vp.texto_detalle(red(p2pwn="VULNERABLE", cve_afectado=[KEV]))
        textos = "\n".join(t for t, _e in lineas)
        self.assertEqual(lineas[0], ("AB12CD34EF56 · 192.168.1.20", "titulo"))
        self.assertIn("P2P SIN CONTRASEÑA", textos)
        self.assertIn("CVE-2021-33044  CVSS 9.8, explotada (CISA KEV), corrige: 2.800", textos)
        self.assertTrue(any(e == "rojo" and "P2P" in t for t, e in lineas))
        limpio = vp.texto_detalle(red(p2pwn="no vulnerable"))
        self.assertTrue(any(e == "verde" for _t, e in limpio))

    def test_objetivo(self):
        self.assertEqual(vp.objetivo_de_fila(red()), ("ip", "192.168.1.20", 37777))
        self.assertEqual(vp.objetivo_de_fila(portable.fila_de_serial({"sn": "AB12CD34EF56"})),
                         ("serie", "AB12CD34EF56", None))


class Broadcast(unittest.TestCase):
    def test_dos_pasadas_juntan_sin_repetir(self):
        """Visto real 25/11/2026: el XVR no contestó a la primera búsqueda y sí a la segunda."""
        pasadas = iter([[], [("2B0000BPAZ00002", {"ip_lan": "192.168.1.108"})]])
        with mock.patch("builtins.print"):
            r = portable.buscar_broadcast(object(), buscar_una=lambda: next(pasadas))
        self.assertEqual([sn for sn, _e in r], ["2B0000BPAZ00002"])
        pasadas = iter([[("A1B2C3D4E5", {})], [("A1B2C3D4E5", {}), ("Z9Y8X7W6V5", {})]])
        with mock.patch("builtins.print"):
            r = portable.buscar_broadcast(object(), buscar_una=lambda: next(pasadas))
        self.assertEqual([sn for sn, _e in r], ["A1B2C3D4E5", "Z9Y8X7W6V5"])

    def test_sin_sdk_no_busca(self):
        self.assertEqual(portable.buscar_broadcast(None, buscar_una=lambda: self.fail()), [])

    def test_por_defecto_sin_la_busqueda_web(self):
        aut = ml.pedir_autorizacion(ipaddress.ip_network("10.0.0.0/30"), None, "J",
                                    lambda p: "AUTORIZO")
        with mock.patch.object(netsd, "_escanear_paralelo") as web, \
                mock.patch("builtins.print"):
            portable.revisar_red(ipaddress.ip_network("10.0.0.0/30"), aut, buscar=list,
                                 comprobar_nube=False)
        web.assert_not_called()


class Autorizacion(unittest.TestCase):
    def test_revisar_red_sin_autorizacion_no_mira(self):
        buscar = mock.Mock(return_value=[])
        with self.assertRaises(ml.SinAutorizacion):
            portable.revisar_red(ipaddress.ip_network("192.168.1.0/24"), None, buscar=buscar)
        buscar.assert_not_called()

    def test_autorizacion_de_otra_red(self):
        aut = ml.pedir_autorizacion(ipaddress.ip_network("10.0.0.0/24"), None, "J",
                                    lambda p: "AUTORIZO")
        with mock.patch("builtins.print"), self.assertRaises(ml.SinAutorizacion):
            portable.revisar_red(ipaddress.ip_network("192.168.1.0/24"), aut, buscar=list)


class Ventana(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(netsd.DahuaNetSDKManager, "_obtener_ip_local",
                              return_value="192.168.1.5")
        p.start()
        self.addCleanup(p.stop)
        try:
            self.v = vp.VentanaPortable(iniciar_sdk=False)
        except Exception as e:   # sin pantalla
            self.skipTest(f"Tk no disponible: {e}")
        self.v.withdraw()
        self.addCleanup(self.v.destroy)

    def test_tecnico_cliente_y_sitio_en_mayusculas(self):
        self.v.var_tecnico.set("pedro")
        self.v.var_cliente.set("Ayuntamiento de ejemplo")
        self.v.var_sitio.set("plaza de españa 1, villaejemplo")
        self.v.var_destinatario.set("jefe de seguridad")
        self.v.update()   # las mayúsculas se aplican justo después (after_idle)
        self.assertEqual(self.v.var_tecnico.get(), "PEDRO")
        self.assertEqual(self.v.var_cliente.get(), "AYUNTAMIENTO DE EJEMPLO")
        self.assertEqual(self.v.var_sitio.get(), "PLAZA DE ESPAÑA 1, VILLAEJEMPLO")
        self.assertEqual(self.v.var_destinatario.get(), "JEFE DE SEGURIDAD")

    def test_entregar_a_va_en_la_portada(self):
        """Pedido 03/12/2026: a quién se entrega la copia, como en la opción 11."""
        self.v.var_cliente.set("AYUNTAMIENTO")
        self.v.var_destinatario.set("JEFE DE SEGURIDAD")
        self.v.netclient = True
        vistas = []

        def trabajar(_desc, tarea, al_terminar=None):
            tarea()
            return True
        dialogo = mock.Mock(resultado=("192.168.1.10", "admin", "x"))
        with mock.patch.object(vp, "_DialogoAuditoria", return_value=dialogo), \
                mock.patch.object(self.v, "_trabajar", side_effect=trabajar), \
                mock.patch.object(netsd, "empezar_tarea_informes"), \
                mock.patch.object(netsd, "_auditar_y_guardar_reporte",
                                  side_effect=lambda *a, portada=None, **k: vistas.append(portada)):
            self.v.auditoria_completa()
        self.assertEqual(vistas[0]["destinatario"], "JEFE DE SEGURIDAD")
        self.assertEqual(vistas[0]["cliente"], "AYUNTAMIENTO")

    def test_contrasena_rechazada_vuelve_a_pedirla(self):
        """Visto real 07/12/2026: con la contraseña mal escrita acababa en «No conectó».
        Ahora avisa y vuelve a abrir el cuadro con el equipo y el usuario, y el foco en
        la contraseña."""
        self.v.netclient = True

        def trabajar(_desc, tarea, al_terminar=None):
            al_terminar(tarea())
            return True

        def auditar(*a, **k):
            netsd._ULTIMO_MOTIVO_REPORTE["motivo"] = netsd.MOTIVO_CREDENCIALES
            return False
        dialogos = [mock.Mock(resultado=("ABC0000000TEST", "operador", "mala")),
                    mock.Mock(resultado=None)]   # el usuario cancela el segundo
        with mock.patch.object(vp, "_DialogoAuditoria", side_effect=dialogos) as dialogo, \
                mock.patch.object(self.v, "_trabajar", side_effect=trabajar), \
                mock.patch.object(self.v, "after", side_effect=lambda _ms, f: f()), \
                mock.patch.object(vp.messagebox, "showwarning") as aviso, \
                mock.patch.object(netsd, "empezar_tarea_informes"), \
                mock.patch.object(netsd, "fallos_tarea_informes", return_value=[]), \
                mock.patch.object(netsd, "_auditar_y_guardar_reporte", side_effect=auditar):
            self.v.auditoria_completa()
        self.assertEqual(dialogo.call_count, 2)
        self.assertIn("rechazó el usuario o la contraseña", aviso.call_args[0][1])
        _padre, inicial, usuario = dialogo.call_args[0]
        self.assertEqual((inicial, usuario), ("ABC0000000TEST", "operador"))
        self.assertTrue(dialogo.call_args[1]["foco_clave"])

    def test_no_conecto_no_vuelve_a_pedir_la_contrasena(self):
        self.v.netclient = True

        def trabajar(_desc, tarea, al_terminar=None):
            al_terminar(tarea())
            return True

        def auditar(*a, **k):
            netsd._ULTIMO_MOTIVO_REPORTE["motivo"] = "No conectó"
            return False
        with mock.patch.object(vp, "_DialogoAuditoria",
                               return_value=mock.Mock(resultado=("ABC0000000TEST", "admin", "x"))
                               ) as dialogo, \
                mock.patch.object(self.v, "_trabajar", side_effect=trabajar), \
                mock.patch.object(vp.messagebox, "showwarning"), \
                mock.patch.object(netsd, "empezar_tarea_informes"), \
                mock.patch.object(netsd, "fallos_tarea_informes", return_value=[]), \
                mock.patch.object(netsd, "_auditar_y_guardar_reporte", side_effect=auditar):
            self.v.auditoria_completa()
        self.assertEqual(dialogo.call_count, 1)

    def test_arma_y_muestra_filas(self):
        self.assertEqual(self.v.var_red.get(), "192.168.1.0/24")
        filas = [red(ip="192.168.1.30", p2pwn="no vulnerable"),
                 red(ip="192.168.1.20", p2pwn="VULNERABLE")]
        self.v.mostrar_filas(filas, "x.csv")
        items = self.v.tabla.get_children()
        self.assertEqual(len(items), 2)
        # el crítico primero, con su color, y elegido
        self.assertEqual(self.v.tabla.item(items[0], "tags"), ("critico",))
        self.assertEqual(self.v.tabla.selection(), (items[0],))
        self.assertIn("P2P SIN CONTRASEÑA", self.v.detalle.get("1.0", "end"))
        self.assertEqual(self.v.lbl_cuentas["critico"].cget("text"), "1")
        self.assertEqual(self.v.lbl_cuentas["bien"].cget("text"), "1")

    def test_sin_autorizo_no_revisa(self):
        self.v.var_tecnico.set("Pedro")
        self.v.var_autorizo.set("autorizo")   # en minúsculas no vale (igual que en texto)
        with mock.patch.object(vp.messagebox, "showwarning") as aviso, \
                mock.patch.object(portable, "revisar_red") as revisar, \
                mock.patch("builtins.print"):
            self.v.revisar_red()
        aviso.assert_called_once()
        revisar.assert_not_called()
        self.assertFalse(self.v.ocupado)

    def test_por_serie_sin_autorizo_no_comprueba(self):
        """Revisión de seguridad 25/11/2026: por número de serie se abre el túnel P2P
        hacia equipos de cualquier sitio; sin técnico y AUTORIZO, nada."""
        self.v.txt_series.insert("1.0", "AB12CD34EF56")
        for tecnico, texto in (("Pedro", ""), ("Pedro", "autorizo"), ("", "AUTORIZO")):
            self.v.var_tecnico.set(tecnico)
            self.v.var_autorizo.set(texto)
            with mock.patch.object(vp.messagebox, "showwarning") as aviso, \
                    mock.patch.object(netsd, "comprobar_seriales_nube") as nube:
                self.v.comprobar_series()
            aviso.assert_called_once()
            nube.assert_not_called()
            self.assertFalse(self.v.ocupado)

    def test_por_serie_con_autorizo(self):
        self.v.txt_series.insert("1.0", "AB12CD34EF56")
        self.v.var_tecnico.set("Pedro")
        self.v.var_autorizo.set("AUTORIZO")
        hechos = []
        with mock.patch.object(self.v, "_trabajar",
                               side_effect=lambda d, tarea, listo: hechos.append(tarea)):
            self.v.comprobar_series()
        res = [{"sn": "AB12CD34EF56", "estado": "fuera_de_linea", "detalle": "",
                "version": "", "puertos": {}}]
        with mock.patch.object(netsd, "comprobar_seriales_nube", return_value=res) as nube, \
                mock.patch.object(netsd, "_mostrar_seriales_nube",
                                  return_value="x.csv") as mostrar:
            filas, ruta = hechos[0]()
        nube.assert_called_once_with(["AB12CD34EF56"])
        self.assertEqual(mostrar.call_args.kwargs["autorizacion"]["tecnico"], "PEDRO")  # en mayúsculas
        self.assertEqual(ruta, "x.csv")

    def test_tecnico_y_autorizo_compartidos_en_los_dos_modos(self):
        def entradas(marco):
            vistas, pila = set(), [marco]
            while pila:
                w = pila.pop()
                pila.extend(w.winfo_children())
                if isinstance(w, vp.tk.Entry):
                    vistas.add(str(w.cget("textvariable")))
            return vistas
        # Una sola vez, fuera de los dos modos y siempre a la vista (visto real 01/12/2026:
        # dentro de cada modo, con el campo Sitio, el botón y AUTORIZO no cabían).
        todas = entradas(self.v)
        for var in (self.v.var_tecnico, self.v.var_cliente, self.v.var_sitio,
                    self.v.var_destinatario, self.v.var_autorizo):
            self.assertIn(str(var), todas)
            self.assertNotIn(str(var), entradas(self.v.marco_serie))
            self.assertNotIn(str(var), entradas(self.v.marco_red))
        # El aviso de AUTORIZO cambia con el modo.
        self.v.var_modo.set("serie")
        self.v._cambio_modo()
        self.assertIn("túnel P2P", self.v.lbl_aviso_autorizacion.cget("text"))
        self.v.var_modo.set("red")
        self.v._cambio_modo()
        self.assertIn("SOLO MIRANDO", self.v.lbl_aviso_autorizacion.cget("text"))

    def test_botones_siempre_a_la_vista_con_la_ventana_al_minimo(self):
        self.v.deiconify()
        self.v.geometry("900x560")
        for modo, boton in (("serie", self.v.btn_serie), ("red", self.v.btn_red)):
            self.v.var_modo.set(modo)
            self.v._cambio_modo()
            self.v.update()
            alto = self.v.winfo_height()
            for w in (boton, self.v.btn_completa):
                self.assertTrue(w.winfo_ismapped(), modo)
                abajo = w.winfo_rooty() - self.v.winfo_rooty() + w.winfo_height()
                self.assertLessEqual(abajo, alto, f"{modo}: botón fuera de la ventana")

    def test_cambio_de_modo(self):
        self.v.var_modo.set("serie")
        self.v._cambio_modo()
        self.v.update_idletasks()
        self.assertTrue(self.v.marco_serie.winfo_manager())
        self.assertFalse(self.v.marco_red.winfo_manager())

    def test_avance_con_retorno_de_carro_no_hace_una_linea_enorme(self):
        """Visto real 25/11/2026: el avance de la búsqueda web ("\\rProbando n/254")
        se pegaba en una sola línea y la ventana se congelaba."""
        self.v._log("[i] Buscando...\n")
        for n in range(1, 255):
            self.v._log(f"\r[i] Probando {n}/254... 0 encontrado(s) hasta ahora.        ")
        self.v._log("\n[OK] fin\n")
        lineas = self.v.registro.get("1.0", "end-1c").split("\n")
        self.assertEqual(lineas[0], "[i] Buscando...")
        self.assertEqual(lineas[1].strip(), "[i] Probando 254/254... 0 encontrado(s) hasta ahora.")
        self.assertEqual(lineas[2], "[OK] fin")

    def test_la_cola_no_acapara_la_ventana(self):
        import time
        for n in range(20000):
            self.v.cola.put(("log", f"\r[i] Probando {n}/20000...   "))
        t0 = time.monotonic()
        self.v._vaciar_cola(presupuesto=0.05)
        self.assertLess(time.monotonic() - t0, 1.0)
        # lo que quedó se procesa en las vueltas siguientes
        while not self.v.cola.empty():
            self.v._vaciar_cola(presupuesto=0.05)
        self.assertIn("19999/20000", self.v.registro.get("1.0", "end"))
        self.assertEqual(len(self.v.registro.get("1.0", "end-1c").split("\n")), 1)

    def test_boton_instalar_solo_en_el_portable_sin_instalar(self):
        self.assertFalse(self.v.btn_instalar.winfo_manager())   # aquí no es portable
        for modo, instalado, visible in ((True, False, True), (True, True, False),
                                         (False, False, False)):
            with mock.patch.object(netsd, "_modo_portable", return_value=modo), \
                    mock.patch.object(netsd, "_portable_instalado", return_value=instalado):
                self.assertEqual(vp.VentanaPortable._se_puede_instalar(), visible)

    def test_propone_la_red_de_los_equipos(self):
        """Visto real 11/12/2026: equipos en otra red. Se propone y queda en «Red»,
        sin revisarla sola (hace falta AUTORIZO otra vez)."""
        import ipaddress
        red = ipaddress.ip_network("192.168.50.0/24")
        self.v.var_red.set(str(red))
        with mock.patch.object(vp.messagebox, "askyesno", return_value=True) as pregunta, \
                mock.patch.object(portable, "revisar_red") as revisar:
            self.v._proponer_otra_red(red, ["192.168.1.21", "192.168.1.22"])
        self.assertIn("192.168.1.0/24", pregunta.call_args[0][1])
        self.assertEqual(self.v.var_red.get(), "192.168.1.0/24")
        revisar.assert_not_called()
        with mock.patch.object(vp.messagebox, "askyesno", return_value=False):
            self.v.var_red.set(str(red))
            self.v._proponer_otra_red(red, ["192.168.1.21"])
        self.assertEqual(self.v.var_red.get(), str(red))
        with mock.patch.object(vp.messagebox, "askyesno") as pregunta:
            self.v._proponer_otra_red(red, [])
        pregunta.assert_not_called()

    def test_instalar_pregunta_antes(self):
        with mock.patch.object(vp.messagebox, "askyesno", return_value=False), \
                mock.patch.object(portable, "instalar") as instalar:
            self.v.instalar_en_pc()
        instalar.assert_not_called()
        self.assertFalse(self.v.ocupado)

    def test_ayuda_abre_el_manual(self):
        import tempfile
        with tempfile.TemporaryDirectory() as carpeta:
            for nombre in (portable.MANUAL, "LEEME.txt"):
                open(os.path.join(carpeta, nombre), "w").close()
            with mock.patch.object(netsd, "_carpeta_programa", return_value=carpeta), \
                    mock.patch.object(vp.VentanaPortable, "_abrir") as abrir:
                self.v.ayuda()
                abrir.assert_called_once_with(os.path.join(carpeta, portable.MANUAL))
                os.remove(os.path.join(carpeta, portable.MANUAL))
                abrir.reset_mock()
                self.v.ayuda()   # sin el PDF: el LEEME
                abrir.assert_called_once_with(os.path.join(carpeta, "LEEME.txt"))

    def test_ayuda_abre_el_manual_del_idioma(self):
        import idioma
        import tempfile
        with tempfile.TemporaryDirectory() as carpeta:
            for nombre in portable.MANUALES:
                open(os.path.join(carpeta, nombre), "w").close()
            with mock.patch.object(netsd, "_carpeta_programa", return_value=carpeta), \
                    mock.patch.object(vp.VentanaPortable, "_abrir") as abrir:
                for ingles, esperado in ((True, portable.MANUAL_EN), (False, portable.MANUAL)):
                    with mock.patch.object(idioma, "es_ingles", return_value=ingles):
                        abrir.reset_mock()
                        self.v.ayuda()
                        abrir.assert_called_once_with(os.path.join(carpeta, esperado))
                # En inglés sin el manual en inglés: el de español
                os.remove(os.path.join(carpeta, portable.MANUAL_EN))
                with mock.patch.object(idioma, "es_ingles", return_value=True):
                    abrir.reset_mock()
                    self.v.ayuda()
                    abrir.assert_called_once_with(os.path.join(carpeta, portable.MANUAL))

    def test_acerca_de(self):
        v = self.v.acerca_de()
        textos = [w.cget("text") for w in v.winfo_children()[0].winfo_children()
                  if isinstance(w, vp.tk.Label)]
        self.assertIn("🛡 Verificador Dahua", textos)
        self.assertIn("☕ ¿Te es útil? Puedes colaborar en Ko-fi", textos)
        enlace = [w for w in v.winfo_children()[0].winfo_children()
                  if isinstance(w, vp.tk.Label) and "Ko-fi" in w.cget("text")][0]
        self.assertEqual(enlace.url, "https://ko-fi.com/juanborges86")
        v.destroy()

    def test_acerca_de_muestra_la_licencia(self):
        """Pedido 07/12/2026: «Acerca de» dice la licencia del verificador (GPL-3.0 con
        excepción de enlace para el NetSDK de Dahua, con su titular) y enlaza la licencia
        y la excepción; los de terceros siguen en «Créditos y licencias»."""
        v = self.v.acerca_de()
        etiquetas = [w for w in v.winfo_children()[0].winfo_children()
                     if isinstance(w, vp.tk.Label)]
        textos = [w.cget("text") for w in etiquetas]
        self.assertIn("Licencia GPL-3.0 con excepción de enlace para el NetSDK de Dahua · "
                      "Copyright (C) 2026 Juan Borges", textos)
        self.assertTrue(any("SIN NINGUNA GARANTÍA" in t and "NetSDK de Dahua" in t
                            for t in textos))
        self.assertTrue(any("dh-p2p y dh-fwd (MIT)" in t for t in textos))
        por_texto = {w.cget("text"): w for w in etiquetas}
        enlace = por_texto["📜 Texto de la licencia (GPL-3.0)"]
        self.assertTrue(enlace.bind("<Button-1>"))
        self.assertEqual(enlace.abrir, self.v.licencia)
        excepcion = por_texto["📜 Excepción para el NetSDK de Dahua"]
        self.assertTrue(excepcion.bind("<Button-1>"))
        with mock.patch.object(vp.VentanaPortable, "licencia", side_effect=lambda c: c):
            self.assertEqual(excepcion.abrir(), "excepcion")
        v.destroy()

    def _textos_fuente(self):
        """La licencia y la excepción del verificador en el código fuente: en la raíz del
        repositorio del verificador, en docs/licencias/ en el del Auditor (cuya raíz
        tiene las del Auditor)."""
        raiz = os.path.dirname(os.path.abspath(vp.__file__))
        fuentes = {}
        for cual, (compilado, en_raiz) in vp._LICENCIAS.items():
            fuentes[cual] = [r for r in (os.path.join(raiz, "docs", "licencias", compilado),
                                         os.path.join(raiz, en_raiz))
                             if os.path.isfile(r)][0]
        return raiz, fuentes

    def test_textos_de_la_licencia_y_la_excepcion(self):
        raiz, fuentes = self._textos_fuente()
        # El titular es el de la cabecera de verificador.py (en el repositorio del
        # verificador; la copia del Auditor no la lleva).
        with open(os.path.join(raiz, "verificador.py"), encoding="utf-8") as f:
            cabecera = f.read()
        if "Copyright" in cabecera:
            self.assertIn(vp.COPYRIGHT, cabecera)
        with open(fuentes["licencia"], encoding="utf-8") as f:
            self.assertIn("GNU GENERAL PUBLIC LICENSE", f.read(400))
        with open(fuentes["excepcion"], encoding="utf-8") as f:
            excepcion = f.read()
        for frase in (vp.COPYRIGHT, "Verificador Dahua - Linking exception for the Dahua NetSDK",
                      "Additional permission under GNU GPL version 3 section 7",
                      "Permiso adicional según la sección 7", "Dahua NetSDK Libraries",
                      "the English version prevails", "remain under Dahua's license"):
            self.assertIn(frase, excepcion)
        self.assertNotIn("Auditor", excepcion)

    def test_licencia_abre_el_texto_o_la_web(self):
        import shutil
        import tempfile
        _raiz, fuentes = self._textos_fuente()
        carpeta = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, carpeta, True)
        lic = os.path.join(carpeta, "licencias")
        os.makedirs(lic)
        with mock.patch.object(netsd, "_carpeta_programa", return_value=carpeta), \
                mock.patch.object(vp.VentanaPortable, "_abrir") as abrir, \
                mock.patch.object(vp.webbrowser, "open") as web, \
                mock.patch.object(vp.messagebox, "showinfo") as aviso:
            for cual, (nombre, _en_raiz) in vp._LICENCIAS.items():
                compilado = os.path.join(lic, nombre)
                with open(compilado, "w") as f:
                    f.write("x")
                abrir.reset_mock()
                self.assertEqual(self.v.licencia(cual), compilado)    # programa compilado
                abrir.assert_called_once_with(compilado)
                os.remove(compilado)
                abrir.reset_mock()
                self.assertEqual(self.v.licencia(cual), fuentes[cual])  # código fuente
                abrir.assert_called_once_with(fuentes[cual])
            self.assertEqual(self.v.licencia(), fuentes["licencia"])   # por defecto, la GPL
            web.assert_not_called()
            abrir.reset_mock()
            with mock.patch.object(vp.os.path, "isfile", return_value=False):
                self.assertEqual(self.v.licencia(), vp.LICENCIA_URL)   # ni uno ni otro
                self.assertIsNone(self.v.licencia("excepcion"))        # no está en la web
            web.assert_called_once_with(vp.LICENCIA_URL)
            aviso.assert_called_once()
            abrir.assert_not_called()

    def test_build_reparte_la_licencia_del_verificador(self):
        with open(os.path.join(os.path.dirname(vp.__file__), "build.bat"), encoding="utf-8") as f:
            build = f.read()
        # Junto a TERCEROS.txt del verificador compilado, que es donde las busca licencia().
        for nombre in (vp.LICENCIA_ARCHIVO, vp.EXCEPCION_ARCHIVO):
            self.assertIn(f'\\verificador\\licencias\\{nombre}"', build)

    def _huella(self, esperada, calculada="ab" * 32):
        marco = vp.tk.Frame(self.v)
        var, estado = self.v._huella_en(marco, ("C:/x/DahuaVerificador.exe", esperada),
                                        calcular=lambda ruta: calculada)
        for _ in range(40):
            self.v.update()
            if var.get() != "calculando…":
                break
            time.sleep(0.05)
        self.v.update()
        self.v.after(200)
        self.v.update()
        return var.get(), estado.cget("text")

    def test_huella_coincide(self):
        huella, texto = self._huella("AB" * 32)   # mayúsculas o minúsculas, igual
        self.assertEqual(huella, "ab" * 32)
        self.assertIn("✔ Coincide", texto)

    def test_huella_no_coincide(self):
        huella, texto = self._huella("cd" * 32)
        self.assertIn("NO coincide", texto)

    def test_huella_sin_sha256_al_lado(self):
        huella, texto = self._huella("")
        self.assertEqual(huella, "ab" * 32)
        self.assertIn("Compárala", texto)

    def test_sin_programa_compilado_no_hay_huella(self):
        self.assertIsNone(self.v._huella_en(vp.tk.Frame(self.v), None))

    def test_creditos_abre_terceros(self):
        import shutil
        import tempfile
        carpeta = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, carpeta, True)
        lic = os.path.join(carpeta, "licencias")
        os.makedirs(lic)
        with mock.patch.object(netsd, "_carpeta_programa", return_value=carpeta), \
                mock.patch.object(vp.VentanaPortable, "_abrir") as abrir:
            self.v.creditos()   # sin TERCEROS.txt: la carpeta
            abrir.assert_called_once_with(lic)
            with open(os.path.join(lic, "TERCEROS.txt"), "w") as f:
                f.write("x")
            abrir.reset_mock()
            self.v.creditos()
            abrir.assert_called_once_with(os.path.join(lic, "TERCEROS.txt"))
        v = self.v.acerca_de()
        textos = [w.cget("text") for w in v.winfo_children()[0].winfo_children()
                  if isinstance(w, vp.tk.Label)]
        self.assertIn("📄 Créditos y licencias de terceros", textos)
        self.assertIn("Desarrollado por Juan Borges con la ayuda de Claude (Anthropic).", textos)
        v.destroy()


if __name__ == "__main__":
    unittest.main()


class SinMetodosRepetidos(unittest.TestCase):
    """Visto real 01/12/2026: un segundo _preguntar_desde_hilo pisó al que contesta las
    preguntas del motor y el informe se cortaba sin evidencia ni huellas."""

    def test_ninguna_clase_define_dos_veces_un_metodo(self):
        import ast
        raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for archivo in ("ventana_portable.py", "portable.py", "netsd.py"):
            with open(os.path.join(raiz, archivo), encoding="utf-8") as f:
                arbol = ast.parse(f.read())
            for clase in (n for n in ast.walk(arbol) if isinstance(n, ast.ClassDef)):
                nombres = [n.name for n in clase.body
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                repetidos = {n for n in nombres if nombres.count(n) > 1}
                self.assertFalse(repetidos, f"{archivo}: {clase.name} repite {repetidos}")


class AbrirEnNavegador(unittest.TestCase):
    """Clic derecho «Abrir en el navegador» (12/12/2026): la URL por IP y la serie P2P."""

    def test_url_por_ip(self):
        self.assertEqual(vp.url_web_de_fila(red()), "http://192.168.1.20")
        self.assertEqual(vp.url_web_de_fila(red(puerto_http="8080")), "http://192.168.1.20:8080")
        # En la red local 'web' es el código HTTP, no el puerto.
        self.assertEqual(vp.url_web_de_fila(red(web="401", puerto_http="80")),
                         "http://192.168.1.20")
        self.assertEqual(vp.url_web_de_fila(red(web="401")), "http://192.168.1.20")
        ip = {"ip": "203.0.113.5", "origen": "ip", "puerto_pedido": None,
              "puertos_abiertos": {37777: "NetSDK", 443: "HTTPS"}}
        self.assertEqual(vp.url_web_de_fila(ip), "https://203.0.113.5")
        ip["web"] = "8443: Login to X"
        self.assertEqual(vp.url_web_de_fila(ip), "https://203.0.113.5:8443")
        self.assertEqual(vp.url_web_de_fila(
            {"ip": "203.0.113.5", "puerto_pedido": 37777,
             "puertos_abiertos": {37777: "NetSDK"}}), "http://203.0.113.5")

    def test_sin_ip_solo_p2p(self):
        f = portable.fila_de_serial({"sn": "AB12CD34EF56", "estado": "en_linea"})
        self.assertIsNone(vp.url_web_de_fila(f))
        self.assertEqual(vp.serie_para_p2p(f), "AB12CD34EF56")
        self.assertIsNone(vp.serie_para_p2p(red(serial="")))
        self.assertIsNone(vp.url_web_de_fila(None))

    def test_p2p_reusa_el_tunel_y_lo_cierra(self):
        """La ventana no abre un túnel suyo: llama a netsd._abrir_web_p2p con la
        contraseña ya pedida y un esperar_cierre que vuelve al cerrar el aviso."""
        llamada = {}

        def falso(serial, usuario, tras_auditar=True, password=None, esperar_cierre=None,
                  sin_clave_primero=False):
            llamada.update(serial=serial, usuario=usuario, password=password)
            return "http://127.0.0.1:5000/"

        try:
            v = vp.VentanaPortable(iniciar_sdk=False)
        except vp.tk.TclError:
            self.skipTest("sin pantalla")
        try:
            with mock.patch.object(netsd, "_ruta_dhfwd", return_value="dh-fwd.exe"), \
                    mock.patch.object(netsd, "_abrir_web_p2p", side_effect=falso), \
                    mock.patch.object(vp.simpledialog, "askstring",
                                      side_effect=["admin", "secreta"]):
                v.abrir_web_p2p("AB12CD34EF56")
                fin = time.time() + 5
                while (v.ocupado or v.tunel_web) and time.time() < fin:
                    v.update()
                    time.sleep(0.02)
            self.assertEqual(llamada, {"serial": "AB12CD34EF56", "usuario": "admin",
                                       "password": "secreta"})
            self.assertIsNone(v.tunel_web)
        finally:
            v.destroy()
