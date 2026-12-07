"""Sello de tiempo RFC 3161 para las entregas a la autoridad.

Una autoridad de sellado de tiempo (TSA) firma "esta huella SHA-256 existía en
este instante". A la TSA solo le llega la huella del archivo, nunca el archivo
ni ningún dato personal. Junto al archivo quedan:

  <archivo>.tsq        la petición (la huella que se mandó)
  <archivo>.tsr        la respuesta firmada por la TSA (la prueba)
  <archivo>.sello.txt  lo mismo explicado, y cómo comprobarlo con OpenSSL

Sin dependencias de ASN.1: la petición se arma a mano (es muy corta) y de la
respuesta se lee lo necesario (estado, huella, nonce, hora). Aquí se comprueba
que la TSA selló NUESTRA huella y nuestro nonce; la firma de la TSA se verifica
con OpenSSL (el .sello.txt trae el comando).
"""
import hashlib
import os
import secrets
from datetime import datetime, timezone

# Gratuitas y públicas. La primera que responda bien es la que sella.
TSAS = ("https://freetsa.org/tsr", "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com")

_OID_SHA256 = bytes.fromhex("0609608648016503040201")          # 2.16.840.1.101.3.4.2.1
_OID_TSTINFO = bytes.fromhex("060b2a864886f70d0109100104")     # 1.2.840.113549.1.9.16.1.4


# -- DER mínimo --------------------------------------------------------------
def _largo(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, contenido):
    return bytes([tag]) + _largo(len(contenido)) + contenido


def _entero(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, b)


def peticion(huella, nonce):
    """TimeStampReq DER (versión 1, SHA-256, nonce, certReq = TRUE)."""
    algoritmo = _tlv(0x30, _OID_SHA256 + b"\x05\x00")
    imprint = _tlv(0x30, algoritmo + _tlv(0x04, huella))
    return _tlv(0x30, _entero(1) + imprint + _entero(nonce) + b"\x01\x01\xff")


def _leer(der, pos):
    """(tag, inicio del contenido, fin) del elemento que empieza en pos."""
    tag = der[pos]
    largo = der[pos + 1]
    pos += 2
    if largo & 0x80:
        n = largo & 0x7F
        largo = int.from_bytes(der[pos:pos + n], "big")
        pos += n
    if pos + largo > len(der):
        raise ValueError("respuesta DER cortada")
    return tag, pos, pos + largo


def _hijos(der, inicio, fin):
    salida, pos = [], inicio
    while pos < fin:
        t, a, b = _leer(der, pos)
        salida.append((t, a, b))
        pos = b
    return salida


def _generalized_time(texto):
    t = texto.rstrip("Z")
    fraccion = ""
    if "." in t:
        t, fraccion = t.split(".", 1)
    dt = datetime.strptime(t, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    if fraccion:
        dt = dt.replace(microsecond=int(fraccion[:6].ljust(6, "0")))
    return dt


def analizar_respuesta(der, huella, nonce):
    """{'ok', 'motivo', 'hora' (UTC), 'serie', 'politica'} de un TimeStampResp."""
    try:
        _t, a, b = _leer(der, 0)
        partes = _hijos(der, a, b)
        _t, sa, sb = partes[0]                               # PKIStatusInfo
        _t, ea, eb = _hijos(der, sa, sb)[0]
        estado = int.from_bytes(der[ea:eb], "big")
        if estado not in (0, 1) or len(partes) < 2:
            return {"ok": False, "motivo": f"la TSA no concedió el sello (estado {estado})"}
        _t, ca, cb = partes[1]                               # ContentInfo
        contenido = _hijos(der, ca, cb)
        _t, xa, xb = contenido[1]                            # [0] EXPLICIT
        _t, da, db = _hijos(der, xa, xb)[0]                  # SignedData
        signed = _hijos(der, da, db)
        _t, ia, ib = signed[2]                               # encapContentInfo
        encap = _hijos(der, ia, ib)
        if der[encap[0][1]:encap[0][2]] != _OID_TSTINFO[2:]:
            return {"ok": False, "motivo": "la respuesta no trae un TSTInfo"}
        _t, oa, ob = _hijos(der, encap[1][1], encap[1][2])[0]   # OCTET STRING
        tst = der[oa:ob]
        _t, ta, tb = _leer(tst, 0)
        campos = _hijos(tst, ta, tb)
        _t, ma, mb = campos[2]                               # messageImprint
        _t, ha, hb = _hijos(tst, ma, mb)[1]
        if tst[ha:hb] != huella:
            return {"ok": False, "motivo": "la TSA selló otra huella"}
        serie = int.from_bytes(tst[campos[3][1]:campos[3][2]], "big", signed=True)
        hora = _generalized_time(tst[campos[4][1]:campos[4][2]].decode("ascii"))
        resto = campos[5:]
        nonce_r = next((int.from_bytes(tst[a2:b2], "big", signed=True)
                        for t2, a2, b2 in resto if t2 == 0x02), None)
        if nonce_r is not None and nonce_r != nonce:
            return {"ok": False, "motivo": "el nonce de la respuesta no es el nuestro"}
        politica = tst[campos[1][1]:campos[1][2]].hex()
        return {"ok": True, "motivo": "", "hora": hora, "serie": serie, "politica": politica}
    except (IndexError, ValueError) as ex:
        return {"ok": False, "motivo": f"respuesta no reconocida ({ex})"}


def huella_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for trozo in iter(lambda: f.read(1024 * 1024), b""):
            h.update(trozo)
    return h.digest()


def sellar_archivo(ruta, tsas=None, timeout=20):
    """Pide el sello de la huella del archivo. Devuelve un dict con 'ok', 'tsa',
    'hora' (UTC), 'tsr', 'tsq', 'txt' y 'motivo' (si no se pudo)."""
    import requests
    huella = huella_archivo(ruta)
    nonce = secrets.randbits(63)
    req = peticion(huella, nonce)
    motivos = []
    for url in (tsas or TSAS):
        try:
            r = requests.post(url, data=req, timeout=timeout,
                              headers={"Content-Type": "application/timestamp-query"})
        except requests.RequestException as ex:
            motivos.append(f"{url}: sin conexión ({type(ex).__name__})")
            continue
        if r.status_code != 200 or not r.content:
            motivos.append(f"{url}: HTTP {r.status_code}")
            continue
        res = analizar_respuesta(r.content, huella, nonce)
        if not res["ok"]:
            motivos.append(f"{url}: {res['motivo']}")
            continue
        with open(ruta + ".tsq", "wb") as f:
            f.write(req)
        with open(ruta + ".tsr", "wb") as f:
            f.write(r.content)
        res.update(tsa=url, tsq=ruta + ".tsq", tsr=ruta + ".tsr", txt=ruta + ".sello.txt",
                   sha256=huella.hex())
        _escribir_explicacion(ruta, res)
        return res
    return {"ok": False, "motivo": "; ".join(motivos) or "ninguna TSA configurada"}


def texto_hora(res):
    """'09/11/2026 21:15:03 UTC (22:15:03 hora de este PC)'."""
    h = res["hora"]
    local = h.astimezone()
    return f"{h:%d/%m/%Y %H:%M:%S} UTC ({local:%H:%M:%S} hora de este PC)"


def _escribir_explicacion(ruta, res):
    nombre = os.path.basename(ruta)
    ca = ("cacert.pem y tsa.crt de https://freetsa.org/" if "freetsa" in res["tsa"] else
          "la cadena de certificados de la TSA (publicada en su web)")
    with open(res["txt"], "w", encoding="utf-8") as f:
        f.write(f"""Sello de tiempo RFC 3161
========================
Archivo sellado : {nombre}
SHA-256         : {res['sha256']}
Autoridad (TSA) : {res['tsa']}
Hora del sello  : {texto_hora(res)}
Nº de serie     : {res['serie']}

Qué prueba: que un archivo con exactamente esa huella SHA-256 existía en esa
hora, según una autoridad independiente. Si el archivo cambia un solo byte, su
huella deja de coincidir. A la TSA solo se le envió la huella, no el archivo.

Cómo comprobarlo (OpenSSL), con {ca}:
  openssl ts -reply -in "{nombre}.tsr" -text
  openssl ts -verify -data "{nombre}" -in "{nombre}.tsr" -CAfile cacert.pem -untrusted tsa.crt
Debe responder "Verification: OK".
""")
