"""Cambios de la revisión de seguridad (19/11/2026): huella del certificado HTTPS entre
auditorías y claves OSINT cifradas en config.json."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import netsd  # noqa: E402

TXT_A = "HTTPS disponible (TLS TLSv1.2), cifrado AES128-GCM de 128 bits, huella 0123456789ABCDEF"
TXT_B = "HTTPS disponible (TLS TLSv1.2), cifrado AES128-GCM de 128 bits, huella FEDCBA9876543210"


def _previo(dev):
    return {"_cmp": netsd._datos_comparables(dev)}


def test_huella_se_lee_del_texto_https():
    assert netsd._huella_cert_https(TXT_A) == "0123456789ABCDEF"
    assert netsd._huella_cert_https("Sin HTTPS (puerto 443 no responde)") is None
    assert netsd._huella_cert_https(None) is None


def test_certificado_cambiado_da_alerta():
    antes = {"https_estado": TXT_A, "firmware": "4.0"}
    ahora = {"https_estado": TXT_B, "firmware": "4.0"}
    cambios = netsd._cambios_datos(ahora, _previo(antes))
    assert "CERTIFICADO HTTPS CAMBIADO: 0123456789ABCDEF -> FEDCBA9876543210" in cambios
    alerta = netsd._evaluar_cambios_datos(cambios)
    assert alerta.startswith("CERTIFICADO HTTPS DISTINTO AL DE LA ÚLTIMA AUDITORÍA")


def test_certificado_cambiado_con_firmware_nuevo_no_alerta():
    antes = {"https_estado": TXT_A, "firmware": "4.0"}
    ahora = {"https_estado": TXT_B, "firmware": "5.0"}
    cambios = netsd._cambios_datos(ahora, _previo(antes))
    assert "certificado HTTPS cambiado (con el firmware)" in cambios
    assert netsd._evaluar_cambios_datos(cambios) is None


def test_mismo_certificado_sin_cambios():
    dev = {"https_estado": TXT_A, "firmware": "4.0"}
    assert netsd._cambios_datos(dev, _previo(dev)) is None


def test_alerta_nueva_tiene_recomendacion_y_nombre():
    assert any(p == "CERTIFICADO HTTPS DISTINTO" for p, _r in netsd._RECOMENDACIONES_POR_ALERTA)
    assert any(p == "CERTIFICADO HTTPS DISTINTO" for p, _e in netsd._ETIQUETAS_ALERTA)


def test_claves_osint_viejas_en_claro_se_siguen_leyendo(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    netsd._guardar_config_usuario({"clave_abuseipdb": "abc123", "clave_greynoise": ""})
    assert netsd._claves_osint() == {"abuseipdb": "abc123", "greynoise": ""}
    guardada = netsd._leer_config_usuario()["clave_abuseipdb"]
    if os.name == "nt":
        # En Windows la clave vieja en claro se cifra con DPAPI al leerla...
        assert guardada.startswith("dpapi:") and "abc123" not in guardada
        # ...y se sigue leyendo igual.
        assert netsd._claves_osint() == {"abuseipdb": "abc123", "greynoise": ""}
    else:
        # Fuera de Windows (sin DPAPI) no se reescribe en claro con otro formato.
        assert guardada == "abc123"


def test_claves_osint_protegidas_se_leen(tmp_path, monkeypatch):
    import avisos
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    netsd._guardar_config_usuario({"clave_greynoise": avisos.proteger("xyz")})
    assert netsd._claves_osint()["greynoise"] == "xyz"
