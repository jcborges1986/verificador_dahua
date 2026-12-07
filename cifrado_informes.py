"""cifrado_informes.py - Informes del Verificador Dahua cifrados con tu clave pública.

Los informes del verificador son un mapa de equipos vulnerables del cliente (serie, IP,
P2P sin contraseña...). Si se pierde el USB, no deben poder leerse. Por eso, al cerrar
el verificador, todo lo que generó en esa sesión dentro de reportes\\ se mete en un solo
archivo informes_AAAAMMDD_HHMMSS.dhcif y se borran los originales.

Por qué con clave pública y no con un ZIP con contraseña:
  - En el USB y en el PC del cliente solo está la clave PÚBLICA (va dentro del .exe al
    compilar). Con ella se cifra, pero no se descifra: perder el USB, o que el PC del
    cliente tenga un keylogger, no expone nada.
  - No hay que escribir ninguna contraseña en el PC del cliente, ni recordarla allí.
  - La clave PRIVADA se queda en tu PC de la oficina (protegida con tu contraseña).
    Solo allí se pueden abrir los informes.
Mientras el verificador está abierto, los informes están en claro para que puedas
enseñarlos al cliente; se cifran al cerrarlo. Si se cierra de golpe (corte de luz,
USB arrancado), se cifran la próxima vez que se abra.

Todo esto está también en el Auditor: opción 30 del menú (y en la ventana, pestaña
Herramientas). Por consola, en tu PC (con el Python del proyecto):
    python cifrado_informes.py generar
        Crea el par de claves (una sola vez), en %LOCALAPPDATA%\\DahuaAuditor: la privada
        (clave_privada_informes.pem) cifrada con la contraseña que elijas, y la pública
        (clave_publica_informes.pem), que build.bat mete en el verificador. Guarda una
        copia de la privada fuera del PC: sin ella los informes no se pueden abrir.
    python cifrado_informes.py abrir <archivo.dhcif o carpeta> [carpeta de destino]
        Descifra y extrae los informes.

Por si olvidas la contraseña o pierdes la clave privada (clave de recuperación EN PAPEL):
    python cifrado_informes.py generar-recuperacion
        Crea una segunda clave (una sola vez) y abre una hoja para imprimir con su código
        y un QR. La hoja ES la llave: guárdala en un sitio seguro (caja fuerte) y no la
        fotografíes ni la mandes por correo. En el PC solo queda la parte pública
        (clave_recuperacion_informes.pub, que build.bat mete en el verificador): desde
        entonces cada informe se cifra para las dos claves y se abre con cualquiera.
    python cifrado_informes.py abrir-recuperacion <archivo.dhcif o carpeta> [destino]
        Abre los informes escribiendo el código de la hoja (sin contraseña).

Formato .dhcif (versión 2): MAGIA2, una entrada por destinatario (la clave AES-256 cifrada
con RSA-OAEP SHA-256 para la clave principal; con X25519 + HKDF + AES-GCM para la de
recuperación) y el ZIP de los informes cifrado con AES-256-GCM, autenticando también la
cabecera. Se siguen abriendo los .dhcif de la versión 1 (solo clave principal).
"""
import base64
import getpass
import hashlib
import io
import json
import os
import struct
import sys
import time
import zipfile
from datetime import datetime

MAGIA = b"DHCIF1\n"
MAGIA2 = b"DHCIF2\n"
_RSA, _X25519 = 1, 2
EXTENSION = ".dhcif"
MARCA_SESION = ".sesion_verificador.json"
ARCHIVO_PUBLICA = "clave_publica_informes.pem"
ARCHIVO_PRIVADA = "clave_privada_informes.pem"
ARCHIVO_RECUPERACION = "clave_recuperacion_informes.pub"
# Margen para relojes de archivos (FAT32 de los USB guarda la hora con 2 s de precisión).
_MARGEN_S = 3


class ErrorCifrado(Exception):
    pass


def _crypto():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return hashes, serialization, padding, rsa, AESGCM


def generar_claves(contrasena, bits=4096):
    """(privada en PEM cifrada con 'contrasena', pública en PEM), en bytes."""
    if not contrasena:
        raise ErrorCifrado("hace falta una contraseña para proteger la clave privada")
    _h, serialization, _p, rsa, _a = _crypto()
    privada = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem_privada = privada.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(contrasena.encode("utf-8")))
    pem_publica = privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem_privada, pem_publica


def _cargar_publica(pem):
    _h, serialization, _p, _r, _a = _crypto()
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    clave = serialization.load_pem_public_key(pem)
    der = clave.public_bytes(serialization.Encoding.DER,
                             serialization.PublicFormat.SubjectPublicKeyInfo)
    return clave, hashlib.sha256(der).digest()


def huella_publica(pem):
    """Huella SHA-256 (hex) de la clave pública: para saber con cuál se cifró."""
    return _cargar_publica(pem)[1].hex()


# ---------------------------------------------------------------------------
# Clave de recuperación (X25519): 32 bytes que caben en un código para imprimir
# ---------------------------------------------------------------------------
def _x25519():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                                  X25519PublicKey)
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return X25519PrivateKey, X25519PublicKey, HKDF, hashes


def _crudo(clave_publica):
    from cryptography.hazmat.primitives import serialization
    return clave_publica.public_bytes(serialization.Encoding.Raw,
                                      serialization.PublicFormat.Raw)


def _codigo_de(privada32):
    """32 bytes -> código para imprimir: base32 con 2 bytes de control, en grupos de 5."""
    control = hashlib.sha256(b"dhcif-recuperacion" + privada32).digest()[:2]
    texto = base64.b32encode(privada32 + control).decode("ascii").rstrip("=")
    return "-".join(texto[i:i + 5] for i in range(0, len(texto), 5))


def _privada_de_codigo(codigo):
    """Código de la hoja (con o sin guiones/espacios) -> 32 bytes. ErrorCifrado si no vale."""
    limpio = "".join(c for c in str(codigo).upper() if c.isalnum())
    limpio = limpio.translate(str.maketrans({"0": "O", "1": "I", "8": "B"}))
    try:
        crudo = base64.b32decode(limpio + "=" * (-len(limpio) % 8))
    except (ValueError, base64.binascii.Error) as e:
        raise ErrorCifrado("el código de recuperación tiene caracteres que no valen") from e
    if len(crudo) != 34 or hashlib.sha256(b"dhcif-recuperacion" + crudo[:32]).digest()[:2] \
            != crudo[32:]:
        raise ErrorCifrado("el código de recuperación no es correcto (revisa que esté "
                           "copiado entero y sin errores)")
    return crudo[:32]


def generar_recuperacion():
    """(código para imprimir, clave pública en base64 para el verificador)."""
    X25519PrivateKey, _pub, _hkdf, _h = _x25519()
    privada = os.urandom(32)
    publica = X25519PrivateKey.from_private_bytes(privada).public_key()
    return _codigo_de(privada), base64.b64encode(_crudo(publica)).decode("ascii")


def recuperacion_de_codigo(codigo):
    """La clave pública (base64) que corresponde a un código: para comprobar la hoja."""
    X25519PrivateKey, _pub, _hkdf, _h = _x25519()
    privada = X25519PrivateKey.from_private_bytes(_privada_de_codigo(codigo))
    return base64.b64encode(_crudo(privada.public_key())).decode("ascii")


def _publica_recuperacion(b64):
    _priv, X25519PublicKey, _hkdf, _h = _x25519()
    try:
        crudo = base64.b64decode(str(b64).strip())
        return X25519PublicKey.from_public_bytes(crudo), crudo
    except ValueError as e:
        raise ErrorCifrado("la clave pública de recuperación no es válida") from e


def _kek(compartido, efimera, receptor):
    _priv, _pub, HKDF, hashes = _x25519()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=efimera + receptor,
                info=b"dhcif2-recuperacion").derive(compartido)


# ---------------------------------------------------------------------------
# Cifrar y descifrar
# ---------------------------------------------------------------------------
def _cifrar(datos, pem_publica, recuperacion=None):
    """(blob .dhcif, clave AES, nonce, aad): lo demás sirve para comprobarlo.
    'recuperacion': la clave pública de recuperación (base64), o None."""
    hashes, _s, padding, _r, AESGCM = _crypto()
    publica, huella = _cargar_publica(pem_publica)
    clave = AESGCM.generate_key(bit_length=256)
    entradas = [(_RSA, huella, publica.encrypt(
        clave, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                            label=None)))]
    if recuperacion:
        X25519PrivateKey, _pub, _hkdf, _h = _x25519()
        receptor, crudo = _publica_recuperacion(recuperacion)
        efimera = X25519PrivateKey.generate()
        efimera_pub = _crudo(efimera.public_key())
        kek = _kek(efimera.exchange(receptor), efimera_pub, crudo)
        n = os.urandom(12)
        entradas.append((_X25519, hashlib.sha256(crudo).digest(),
                         efimera_pub + n + AESGCM(kek).encrypt(n, clave, b"dhcif2")))
    cabecera = MAGIA2 + bytes([len(entradas)]) + b"".join(
        bytes([tipo]) + h + struct.pack(">H", len(d)) + d for tipo, h, d in entradas)
    nonce = os.urandom(12)
    cifrado = AESGCM(clave).encrypt(nonce, datos, cabecera)
    return cabecera + nonce + cifrado, clave, nonce, cabecera


def cifrar_bytes(datos, pem_publica, recuperacion=None):
    return _cifrar(datos, pem_publica, recuperacion)[0]


def _partes(blob):
    """(entradas [(tipo, huella, datos)], aad, nonce, cifrado) de un .dhcif (v1 o v2)."""
    try:
        if blob.startswith(MAGIA2):
            pos = len(MAGIA2)
            cuantas = blob[pos]
            pos += 1
            entradas = []
            for _ in range(cuantas):
                tipo, huella = blob[pos], blob[pos + 1:pos + 33]
                (n,) = struct.unpack(">H", blob[pos + 33:pos + 35])
                entradas.append((tipo, huella, blob[pos + 35:pos + 35 + n]))
                pos += 35 + n
            aad = blob[:pos]
        elif blob.startswith(MAGIA):
            pos = len(MAGIA)
            huella = blob[pos:pos + 32]
            (n,) = struct.unpack(">H", blob[pos + 32:pos + 34])
            entradas = [(_RSA, huella, blob[pos + 34:pos + 34 + n])]
            pos += 34 + n
            aad = MAGIA + huella
        else:
            raise ValueError("magia")
        nonce = blob[pos:pos + 12]
        if len(nonce) != 12 or any(len(h) != 32 for _t, h, _d in entradas):
            raise ValueError("corto")
        return entradas, aad, nonce, blob[pos + 12:]
    except (IndexError, struct.error, ValueError) as e:
        raise ErrorCifrado("no es un archivo de informes cifrados del verificador") from e


def _abrir_cuerpo(clave, aad, nonce, cifrado):
    _h, _s, _p, _r, AESGCM = _crypto()
    try:
        return AESGCM(clave).decrypt(nonce, cifrado, aad)
    except Exception as e:
        raise ErrorCifrado("el archivo está dañado o fue modificado") from e


def descifrar_bytes(blob, pem_privada, contrasena):
    """Con la clave principal (archivo .pem y su contraseña)."""
    hashes, serialization, padding, _r, _a = _crypto()
    entradas, aad, nonce, cifrado = _partes(blob)
    try:
        privada = serialization.load_pem_private_key(
            pem_privada, password=contrasena.encode("utf-8") if contrasena else None)
    except (ValueError, TypeError) as e:
        raise ErrorCifrado("contraseña de la clave privada incorrecta") from e
    _pub, huella_mia = _cargar_publica(privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    mia = next((d for tipo, h, d in entradas if tipo == _RSA and h == huella_mia), None)
    if mia is None:
        otra = next((h for tipo, h, _d in entradas if tipo == _RSA), b"")
        raise ErrorCifrado("estos informes se cifraron con otra clave (huella "
                           f"{otra.hex()[:16]}…, la tuya es {huella_mia.hex()[:16]}…)")
    try:
        clave = privada.decrypt(mia, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=None))
    except ValueError as e:
        raise ErrorCifrado("el archivo está dañado o fue modificado") from e
    return _abrir_cuerpo(clave, aad, nonce, cifrado)


def descifrar_con_recuperacion(blob, codigo):
    """Con el código de la hoja de recuperación (sin contraseña)."""
    _h, _s, _p, _r, AESGCM = _crypto()
    X25519PrivateKey, X25519PublicKey, _hkdf, _hh = _x25519()
    privada = X25519PrivateKey.from_private_bytes(_privada_de_codigo(codigo))
    crudo = _crudo(privada.public_key())
    entradas, aad, nonce, cifrado = _partes(blob)
    mia = next((d for tipo, h, d in entradas
                if tipo == _X25519 and h == hashlib.sha256(crudo).digest()), None)
    if mia is None:
        raise ErrorCifrado("estos informes no se cifraron para esta clave de recuperación "
                           "(son de antes de crearla, o de otra hoja)")
    efimera, n, envuelta = mia[:32], mia[32:44], mia[44:]
    kek = _kek(privada.exchange(X25519PublicKey.from_public_bytes(efimera)), efimera, crudo)
    try:
        clave = AESGCM(kek).decrypt(n, envuelta, b"dhcif2")
    except Exception as e:
        raise ErrorCifrado("el archivo está dañado o fue modificado") from e
    return _abrir_cuerpo(clave, aad, nonce, cifrado)


def hoja_recuperacion_html(codigo, publica_b64, ahora=None):
    """La hoja para imprimir: el código en grande y un QR con el mismo código."""
    import html
    ahora = ahora or datetime.now()
    qr = ""
    try:
        import segno
        buf = io.BytesIO()
        segno.make(codigo.replace("-", ""), error="m").save(buf, kind="svg", scale=6,
                                                            border=2, xmldecl=False)
        qr = buf.getvalue().decode("utf-8")
    except Exception:
        qr = "<p>(QR no disponible: instala segno; el código de abajo basta)</p>"
    huella = hashlib.sha256(base64.b64decode(publica_b64)).hexdigest()[:16]
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Clave de recuperación de informes</title>
<style>body{{font-family:Arial,sans-serif;margin:2cm;color:#000}}
.codigo{{font-family:Consolas,monospace;font-size:20pt;letter-spacing:2px;
border:2px solid #000;padding:12px;word-break:break-all}}
.aviso{{border-left:6px solid #c00;padding:6px 12px}}</style></head><body>
<h1>Verificador Dahua: clave de recuperación de informes</h1>
<p>Creada el {ahora:%d/%m/%Y %H:%M}. Huella: {html.escape(huella)}</p>
<p class="aviso"><b>Esta hoja ES la llave.</b> Con ella se abren todos los informes
cifrados del verificador, sin contraseña. Guárdala en papel en un sitio seguro (caja
fuerte, notaría). No la fotografíes, no la escanees y no la mandes por correo.</p>
<p>Código:</p>
<p class="codigo">{html.escape(codigo)}</p>
{qr}
<h2>Cómo se usa</h2>
<p>En el PC donde esté el proyecto del Auditor:<br>
<code>py -3.14 cifrado_informes.py abrir-recuperacion &lt;carpeta con los .dhcif&gt;</code><br>
y escribe el código de arriba (los guiones y espacios dan igual).</p>
<p>Solo abre los informes cifrados <b>después</b> de crear esta clave y de volver a
compilar el verificador.</p>
</body></html>
"""


# ---------------------------------------------------------------------------
# Carpeta de informes del verificador
# ---------------------------------------------------------------------------
def archivos_desde(carpeta, desde):
    """Archivos de 'carpeta' (con subcarpetas) cambiados desde 'desde' (time.time()),
    sin los ya cifrados ni la marca de sesión. Rutas absolutas, ordenadas."""
    salida = []
    for raiz, _dirs, nombres in os.walk(carpeta):
        for n in nombres:
            if n.lower().endswith(EXTENSION) or n == MARCA_SESION:
                continue
            ruta = os.path.join(raiz, n)
            try:
                if os.path.getmtime(ruta) >= desde - _MARGEN_S:
                    salida.append(ruta)
            except OSError:
                continue
    return sorted(salida)


def _zip_en_memoria(carpeta, archivos):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for ruta in archivos:
            z.write(ruta, os.path.relpath(ruta, carpeta))
    return buf.getvalue()


def _borrar_vacias(carpeta, archivos):
    dirs = sorted({os.path.dirname(a) for a in archivos}, key=len, reverse=True)
    raiz = os.path.normcase(os.path.abspath(carpeta))
    for d in dirs:
        while os.path.normcase(os.path.abspath(d)).startswith(raiz + os.sep):
            try:
                os.rmdir(d)   # solo si quedó vacía
            except OSError:
                break
            d = os.path.dirname(d)


def cifrar_archivos(carpeta, archivos, pem_publica, ahora=None, recuperacion=None):
    """Mete 'archivos' (de 'carpeta') en un .dhcif nuevo en 'carpeta' y borra los
    originales, solo después de comprobar que el .dhcif escrito se descifra bien.
    Devuelve la ruta del .dhcif, o None si no había nada. ErrorCifrado si falla
    (entonces no se borra nada)."""
    archivos = [a for a in archivos if os.path.isfile(a)]
    if not archivos:
        return None
    datos = _zip_en_memoria(carpeta, archivos)
    blob, clave, _nonce, _aad = _cifrar(datos, pem_publica, recuperacion)
    ahora = ahora or datetime.now()
    base = os.path.join(carpeta, f"informes_{ahora:%Y%m%d_%H%M%S}")
    ruta, n = base + EXTENSION, 1
    while os.path.exists(ruta):
        n += 1
        ruta = f"{base}_{n}{EXTENSION}"
    temporal = ruta + ".tmp"
    with open(temporal, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporal, ruta)
    # Leído otra vez del disco y descifrado con la clave de esta vez: si el USB lo
    # escribió mal, no se borra nada.
    with open(ruta, "rb") as f:
        leido = f.read()
    try:
        _entradas, aad_leido, nonce_leido, cifrado = _partes(leido)
        if _abrir_cuerpo(clave, aad_leido, nonce_leido, cifrado) != datos:
            raise ValueError("distinto")
    except Exception as e:
        raise ErrorCifrado(f"el archivo cifrado no se escribió bien en {ruta}: se "
                           "conservan los informes sin cifrar") from e
    for a in archivos:
        try:
            os.remove(a)
        except OSError:
            pass
    _borrar_vacias(carpeta, archivos)
    return ruta


def iniciar_sesion(carpeta, pem_publica, ahora=None, recuperacion=None):
    """Al abrir el verificador: cifra lo que dejó una sesión que se cortó y marca el
    inicio de esta. Devuelve la ruta del .dhcif de lo pendiente, o None."""
    os.makedirs(carpeta, exist_ok=True)
    pendiente = cerrar_sesion(carpeta, pem_publica, recuperacion)
    with open(os.path.join(carpeta, MARCA_SESION), "w", encoding="utf-8") as f:
        json.dump({"inicio": ahora if ahora is not None else time.time()}, f)
    return pendiente


def cerrar_sesion(carpeta, pem_publica, recuperacion=None):
    """Al cerrar: cifra lo de esta sesión y quita la marca. Ruta del .dhcif o None."""
    marca = os.path.join(carpeta, MARCA_SESION)
    try:
        with open(marca, encoding="utf-8") as f:
            inicio = float(json.load(f)["inicio"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    ruta = cifrar_archivos(carpeta, archivos_desde(carpeta, inicio), pem_publica,
                           recuperacion=recuperacion)
    try:
        os.remove(marca)
    except OSError:
        pass
    return ruta


def abrir(ruta, pem_privada, contrasena, destino):
    """Descifra un .dhcif y lo extrae en 'destino'. Devuelve los nombres extraídos."""
    with open(ruta, "rb") as f:
        return _extraer(descifrar_bytes(f.read(), pem_privada, contrasena), destino)


def abrir_con_recuperacion(ruta, codigo, destino):
    """Como abrir(), con el código de la hoja de recuperación."""
    with open(ruta, "rb") as f:
        return _extraer(descifrar_con_recuperacion(f.read(), codigo), destino)


def _extraer(datos, destino):
    destino_abs = os.path.abspath(destino)
    nombres = []
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        for info in z.infolist():
            final = os.path.abspath(os.path.join(destino_abs, info.filename))
            if os.path.commonpath([final, destino_abs]) != destino_abs:
                raise ErrorCifrado(f"ruta no permitida dentro del archivo: {info.filename}")
            z.extract(info, destino_abs)
            nombres.append(info.filename)
    return nombres


# ---------------------------------------------------------------------------
# Línea de comandos (en tu PC)
# ---------------------------------------------------------------------------
def carpeta_claves():
    """%LOCALAPPDATA%\\DahuaAuditor: las tres claves de este PC (build.bat también las
    busca aquí al compilar el verificador)."""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DahuaAuditor")


def _carpetas_antiguas():
    """Donde dejaba las claves la versión de consola: la carpeta actual y la del programa."""
    return (os.getcwd(), os.path.dirname(os.path.abspath(__file__)))


def _ruta_clave(nombre):
    """La clave en %LOCALAPPDATA%\\DahuaAuditor; si no está ahí pero sí en la carpeta
    del programa o en la carpeta actual (claves creadas antes por consola), esa."""
    ruta = os.path.join(carpeta_claves(), nombre)
    if not os.path.isfile(ruta):
        for base in _carpetas_antiguas():
            antigua = os.path.join(base, nombre)
            if os.path.isfile(antigua):
                return antigua
    return ruta


def _ruta_privada():
    return _ruta_clave(ARCHIVO_PRIVADA)


def _ruta_publica():
    return _ruta_clave(ARCHIVO_PUBLICA)


def _ruta_recuperacion():
    return _ruta_clave(ARCHIVO_RECUPERACION)


def estado_claves():
    """{"principal": bool, "recuperacion": bool} de este PC."""
    return {"principal": os.path.isfile(_ruta_privada()) and os.path.isfile(_ruta_publica()),
            "recuperacion": os.path.isfile(_ruta_recuperacion())}


def _generar_recuperacion(preguntar=input):
    """Crea la clave de recuperación en papel. 0 si se creó."""
    import tempfile
    import webbrowser
    ruta = _ruta_recuperacion()
    if os.path.exists(ruta):
        print(f"[-] Ya hay una clave de recuperación ({ruta}). No se pisa: los informes "
              "cifrados con ella solo se abren con su hoja.")
        return 1
    codigo, publica = generar_recuperacion()
    hoja = os.path.join(tempfile.mkdtemp(prefix="dhcif_"), "hoja_recuperacion.html")
    with open(hoja, "w", encoding="utf-8") as f:
        f.write(hoja_recuperacion_html(codigo, publica))
    print(f"[i] Se abre la hoja para imprimir: {hoja}")
    webbrowser.open("file:///" + hoja.replace("\\", "/"))
    try:
        while True:
            escrito = preguntar("Cuando la tengas impresa, escribe aquí el código de la HOJA "
                                "IMPRESA (para comprobar que se lee bien), o 'cancelar': ")
            if escrito.strip().lower() == "cancelar":
                print("[i] Cancelado: no se creó la clave de recuperación.")
                return 1
            try:
                if recuperacion_de_codigo(escrito) == publica:
                    break
            except ErrorCifrado:
                pass
            print("[-] No coincide. Revisa el código de la hoja y vuelve a escribirlo.")
    finally:
        try:
            os.remove(hoja)
            os.rmdir(os.path.dirname(hoja))
        except OSError:
            pass
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="ascii") as f:
        f.write(publica + "\n")
    print(f"[+] Clave de recuperación guardada (solo la parte pública): {ruta}")
    print("[i] La hoja se borró de este PC: la única copia es la impresa. Guárdala en un "
          "sitio seguro.")
    print("[i] Vuelve a compilar con build.bat para que el verificador cifre también con ella.")
    return 0


def _generar(pedir_clave=getpass.getpass):
    """Crea el par de claves principal. 0 si se creó."""
    privada, publica = _ruta_privada(), _ruta_publica()
    if os.path.exists(privada) or os.path.exists(publica):
        print(f"[-] Ya hay claves ({privada} o {publica}). No se pisan: si de verdad "
              "quieres otras, mueve antes las actuales (sin la privada vieja no se abren "
              "los informes cifrados con ella).")
        return 1
    c1 = pedir_clave("Contraseña para proteger la clave privada: ")
    c2 = pedir_clave("Repítela: ")
    if not c1 or c1 != c2:
        print("[-] Las contraseñas no coinciden o están vacías.")
        return 1
    print("[i] Generando el par de claves RSA de 4096 bits (unos segundos)...")
    pem_privada, pem_publica = generar_claves(c1)
    os.makedirs(os.path.dirname(privada), exist_ok=True)
    with open(privada, "wb") as f:
        f.write(pem_privada)
    with open(publica, "wb") as f:
        f.write(pem_publica)
    print(f"[+] Clave privada: {privada}")
    print(f"[+] Clave pública: {publica}")
    print(f"[i] Huella: {huella_publica(pem_publica)}")
    print("[!] Guarda una copia de la clave privada (y su contraseña) fuera de este PC: "
          "sin ella no se pueden abrir los informes.")
    print("[i] Vuelve a compilar con build.bat para que el verificador cifre con ella.")
    print("[i] Recomendado: crea también la clave de recuperación en papel, por si olvidas "
          "la contraseña o pierdes este PC (opción 30 del Auditor).")
    return 0


def _abrir(origen, destino=None, recuperacion=False, preguntar=input,
           pedir_clave=getpass.getpass):
    """Abre un .dhcif o todos los de una carpeta. 0 si se abrieron todos."""
    if not recuperacion:
        try:
            with open(_ruta_privada(), "rb") as f:
                pem = f.read()
        except OSError:
            print(f"[-] No encuentro la clave privada en {_ruta_privada()}. Si la perdiste, "
                  "usa la hoja de recuperación (opción 30 del Auditor).")
            return 1
    if os.path.isdir(origen):
        archivos = sorted(os.path.join(origen, n) for n in os.listdir(origen)
                          if n.lower().endswith(EXTENSION))
    else:
        archivos = [origen]
    if not archivos:
        print("[-] No hay archivos .dhcif ahí.")
        return 1
    if recuperacion:
        codigo = preguntar("Código de la hoja de recuperación: ")
    else:
        contrasena = pedir_clave("Contraseña de la clave privada: ")
    fallos = 0
    for a in archivos:
        carpeta = destino or os.path.splitext(a)[0]
        try:
            if recuperacion:
                nombres = abrir_con_recuperacion(a, codigo, carpeta)
            else:
                nombres = abrir(a, pem, contrasena, carpeta)
            print(f"[+] {os.path.basename(a)}: {len(nombres)} archivo(s) en {carpeta}")
        except (ErrorCifrado, OSError, zipfile.BadZipFile) as e:
            print(f"[-] {os.path.basename(a)}: {e}")
            fallos += 1
    return 1 if fallos else 0


def main(args):
    if args[:1] == ["generar"]:
        return _generar()
    if args[:1] == ["abrir"] and len(args) in (2, 3):
        return _abrir(*args[1:])
    if args[:1] == ["generar-recuperacion"]:
        return _generar_recuperacion()
    if args[:1] == ["abrir-recuperacion"] and len(args) in (2, 3):
        return _abrir(*args[1:], recuperacion=True)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
