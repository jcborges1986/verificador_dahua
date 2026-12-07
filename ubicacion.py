"""Ubicación de un equipo Dahua para el informe del auditor.

Dos fuentes, independientes:

1. La ubicación configurada en el propio equipo (solo lectura): dirección de
   la config General (MachineAddress), GPS / Location (coordenadas, altitud,
   estado) y, en cámaras de tráfico ITC, TrafficSnapshot / TrafficGlobal
   (dirección del punto, vía, código de carretera, punto de control,
   sentido). Lo que el equipo no tenga se ignora sin error.

2. La ubicación aproximada de su IP pública, buscada en una base local
   DB-IP "IP to City Lite" (CC BY 4.0). La IP no se envía a ninguna web: solo
   se descarga la base (archivo público) cuando falta o es vieja.
"""
import glob
import gzip
import ipaddress
import json
import logging
import os
import re
import shutil
import threading
import time
from datetime import date, timedelta

log = logging.getLogger("netsd")

# Configs (getConfig) que pueden traer la ubicación. Las que el equipo no
# tenga contestan "not support" y se saltan.
CONFIGS_UBICACION = ("General", "Location", "LocationInfo", "GPS",
                     "TrafficSnapshot", "TrafficGlobal")

AVISO_IP = ("aproximada por IP (puede errar varios km; con 4G/CGNAT puede indicar "
            "la central del operador)")
ATRIBUCION_DBIP = "IP Geolocation by DB-IP (https://db-ip.com)"

# ----------------------------------------------------------------------------
# Ubicación configurada en el equipo
# ----------------------------------------------------------------------------

# Clave (en minúsculas) -> qué es. Solo se buscan dentro de las configs de
# CONFIGS_UBICACION, no en todo el equipo.
_CLAVES_TEXTO = {
    "machineaddress": "Dirección", "deviceaddress": "Dirección",
    "detailedaddress": "Dirección", "address": "Dirección",
    "installaddress": "Dirección", "installationaddress": "Dirección",
    "machineaddr": "Dirección", "location": "Lugar", "locationname": "Lugar",
    "place": "Lugar", "placename": "Lugar", "sitename": "Lugar",
    "city": "Localidad", "province": "Provincia", "district": "Zona",
    "roadname": "Vía", "road": "Vía", "roadwayname": "Vía", "streetname": "Vía",
    "roadwayno": "Código de vía", "roadcode": "Código de vía",
    "roadno": "Código de vía", "roadnumber": "Código de vía",
    "highwaycode": "Código de vía",
    "checkpoint": "Punto de control", "checkpointname": "Punto de control",
    "checkpointcode": "Punto de control", "checkpointid": "Punto de control",
    "pointname": "Punto de control", "pointcode": "Punto de control",
    "crossingname": "Punto de control", "intersection": "Punto de control",
    "intersectionname": "Punto de control", "junctionname": "Punto de control",
    "drivingdirection": "Sentido", "roaddirection": "Sentido",
}
_ORDEN_TEXTO = ("Dirección", "Lugar", "Localidad", "Provincia", "Zona", "Vía",
                "Código de vía", "Punto de control", "Sentido")
_CLAVES_LAT = ("latitude", "latidude", "lat")
_CLAVES_LON = ("longitude", "lon", "lng", "long")
_CLAVES_ALT = ("altitude", "alt")
_CLAVES_HEM_LAT = ("latitudetype", "lathemisphere", "latitudehemisphere", "ns",
                   "northsouth", "northorsouth", "latitudedirection", "latitudeflag",
                   "latdir")
_CLAVES_HEM_LON = ("longitudetype", "lonhemisphere", "longitudehemisphere", "ew",
                   "eastwest", "eastorwest", "longitudedirection", "longitudeflag",
                   "londir")
# Valores de fábrica o vacíos que no son una ubicación.
_VACIOS = {"", "0", "none", "null", "n/a", "nd", "n/d", "unknown", "default", "-"}
_SENTIDOS = {"approach": "acercándose", "leave": "alejándose"}


def _texto_valido(valor):
    if isinstance(valor, bool) or valor is None:
        return None
    if isinstance(valor, (int, float)):
        return None  # un número suelto no es una dirección
    texto = " ".join(str(valor).split())
    return None if texto.lower() in _VACIOS else texto


def _es_nombre_de_campo(texto, clave):
    """'MachineAddress' / 'machine address' en el campo MachineAddress."""
    return re.sub(r"[\s_.-]", "", texto).lower() == clave


def _texto_sentido(valor):
    """["Approach", "Sevilla", "Huelva"] -> 'acercándose (Sevilla → Huelva)'."""
    if isinstance(valor, list):
        partes = [_texto_valido(v) for v in valor]
        partes = [p for p in partes if p]
        if not partes:
            return None
        primero = _SENTIDOS.get(partes[0].lower())
        if primero:
            resto = partes[1:]
            return primero + (f" ({' → '.join(resto)})" if resto else "")
        return " → ".join(partes)
    texto = _texto_valido(valor)
    if texto:
        return _SENTIDOS.get(texto.lower(), texto)
    return None


def _numero(valor):
    """Número de una coordenada: (float o None, hemisferio 'N/S/E/W' o None).
    Acepta 40.4, '40,4', 'N40.4', '40.4 N', '40°25\\'30.5"N', '-3.7', 'O 3.7'."""
    if isinstance(valor, bool) or valor is None:
        return None, None
    if isinstance(valor, (int, float)):
        return float(valor), None
    texto = str(valor).strip().upper()
    if not texto:
        return None, None
    hem = None
    m = re.match(r"^([NSEWO])\b\s*|^([NSEWO])(?=[\d\s-])", texto)
    if m:
        hem = m.group(1) or m.group(2)
        texto = texto[m.end():].strip()
    m = re.search(r"\s*([NSEWO])$", texto)
    if m:
        hem = hem or m.group(1)
        texto = texto[:m.start()].strip()
    if hem == "O":  # Oeste
        hem = "W"
    nums = re.findall(r"-?\d+(?:[.,]\d+)?", texto)
    if not nums:
        return None, hem
    nums = [float(n.replace(",", ".")) for n in nums]
    if len(nums) == 1:
        return nums[0], hem
    if re.search(r"[°º'′\"″:]|\s", texto) and len(nums) <= 3:
        grados = nums[0]
        signo = -1 if grados < 0 or texto.lstrip().startswith("-") else 1
        total = abs(grados) + nums[1] / 60 + (nums[2] / 3600 if len(nums) > 2 else 0)
        return signo * total, hem
    return None, hem


def _hemisferio(valor):
    texto = _texto_valido(valor)
    if not texto:
        return None
    letra = texto.strip().upper()[:1]
    return {"O": "W"}.get(letra, letra) if letra in "NSEWO" else None


def _nmea(v):
    """ddmm.mmmm (NMEA) -> grados, o None si no encaja."""
    grados = int(abs(v) // 100)
    minutos = abs(v) - grados * 100
    if minutos >= 60:
        return None
    return (grados + minutos / 60) * (-1 if v < 0 else 1)


def coordenadas_decimales(lat_crudo, lon_crudo, hem_lat=None, hem_lon=None):
    """(lat, lon) en grados decimales o None. Formatos admitidos:
    - grados decimales (40.416775, -3.703790), también como texto con coma;
    - grados·1e6 o ·1e7 (40416775);
    - el de NET_GPS_INFO del SDK: lat+90 y lon+180 en millonésimas de grado
      (130416775, 176296210);
    - NMEA ddmm.mmmm (4025.0065) con el hemisferio aparte;
    - grados/minutos/segundos en texto (40°25'0.39"N);
    - hemisferio aparte (N/S/E/W, North/South, Oeste...) o pegado al número."""
    lat, h1 = _numero(lat_crudo)
    lon, h2 = _numero(lon_crudo)
    if lat is None or lon is None:
        return None
    hem_lat = _hemisferio(hem_lat) or h1
    hem_lon = _hemisferio(hem_lon) or h2
    if abs(lat) > 90 or abs(lon) > 180:
        if (not hem_lat and not hem_lon and 0 <= lat <= 180e6 and 0 <= lon <= 360e6
                and (lat > 90e6 or lon > 180e6)):
            # NET_GPS_INFO: desplazadas para no tener signo.
            lat, lon = lat / 1e6 - 90, lon / 1e6 - 180
        elif max(abs(lat), abs(lon)) < 100000:
            lat, lon = _nmea(lat), _nmea(lon)
            if lat is None or lon is None:
                return None
        else:
            for escala in (1e6, 1e7):
                if abs(lat) / escala <= 90 and abs(lon) / escala <= 180:
                    lat, lon = lat / escala, lon / escala
                    break
            else:
                return None
    if hem_lat in ("S", "N"):
        lat = abs(lat) * (-1 if hem_lat == "S" else 1)
    if hem_lon in ("W", "E"):
        lon = abs(lon) * (-1 if hem_lon == "W" else 1)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    if abs(lat) < 1e-6 and abs(lon) < 1e-6:
        return None  # 0,0 = sin configurar
    return round(lat, 6), round(lon, 6)


def _buscar(obj, encontrados, coords, origen):
    """Recorre la tabla y junta textos de ubicación y pares de coordenadas."""
    if isinstance(obj, list):
        for v in obj:
            _buscar(v, encontrados, coords, origen)
        return
    if not isinstance(obj, dict):
        return
    bajas = {str(k).lower(): v for k, v in obj.items()}
    lat_k = next((k for k in _CLAVES_LAT if k in bajas), None)
    lon_k = next((k for k in _CLAVES_LON if k in bajas), None)
    if lat_k and lon_k:
        par = coordenadas_decimales(
            bajas[lat_k], bajas[lon_k],
            next((bajas[k] for k in _CLAVES_HEM_LAT if k in bajas), None),
            next((bajas[k] for k in _CLAVES_HEM_LON if k in bajas), None))
        if par:
            alt = next((bajas[k] for k in _CLAVES_ALT if k in bajas), None)
            alt, _ = _numero(alt)
            coords.append((par, alt if alt not in (None, 0.0) else None, origen))
    for k, v in obj.items():
        clave = str(k).lower()
        tipo = _CLAVES_TEXTO.get(clave)
        if tipo and not isinstance(v, dict):
            texto = (_texto_sentido(v) if tipo == "Sentido"
                     else _texto_valido(v) if not isinstance(v, list)
                     else ", ".join(filter(None, map(_texto_valido, v))) or None)
            if texto and _es_nombre_de_campo(texto, clave):
                # Valor de fábrica: el equipo trae el nombre del campo como
                # valor (visto real 15/11/2026 en un XVR: MachineAddress =
                # "MachineAddress", igual que MachineName = "MachineName").
                texto = None
            if texto and (tipo, texto) not in encontrados:
                encontrados.append((tipo, texto))
        elif isinstance(v, (dict, list)):
            _buscar(v, encontrados, coords, origen)


def ubicacion_de_configs(tablas):
    """tablas: {nombre_config: tabla (dict/lista) o None}. Devuelve
    (ubicacion_txt o None, coordenadas_txt o None)."""
    encontrados, coords, estado_gps, fuentes = [], [], None, []
    for nombre, tabla in (tablas or {}).items():
        if not tabla:
            continue
        antes = (len(encontrados), len(coords))
        _buscar(tabla, encontrados, coords, nombre)
        if nombre.upper() == "GPS":
            t = tabla[0] if isinstance(tabla, list) and tabla else tabla
            if isinstance(t, dict) and isinstance(t.get("Enable"), bool):
                estado_gps = "GPS activado" if t["Enable"] else "GPS desactivado"
        if (len(encontrados), len(coords)) != antes:
            fuentes.append(nombre)
    ubicacion = None
    if encontrados:
        partes = []
        for tipo in _ORDEN_TEXTO:
            valores = []
            for t, v in encontrados:
                if t == tipo and v not in valores:
                    valores.append(v)
            if valores:
                partes.append(f"{tipo}: {' / '.join(valores)}")
        ubicacion = " · ".join(partes) + f" (config {', '.join(fuentes)})"
    coordenadas = None
    if coords:
        (lat, lon), alt, origen = coords[0]
        coordenadas = f"{lat:.6f}, {lon:.6f}"
        if alt is not None:
            coordenadas += f" · altitud {alt:g} m"
        coordenadas += f" (config {origen})"
    if estado_gps:
        coordenadas = f"{coordenadas} · {estado_gps}" if coordenadas else estado_gps
    return ubicacion, coordenadas


def tabla_de_respuesta(crudo):
    """Texto JSON de GetNewDevConfig -> tabla (dict o lista) o None."""
    if not crudo:
        return None
    try:
        data = json.loads(crudo)
    except (ValueError, TypeError):
        return None
    parametros = data.get("params", data) if isinstance(data, dict) else data
    tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros
    if isinstance(tabla, list) and len(tabla) == 1:
        tabla = tabla[0]
    return tabla if isinstance(tabla, (dict, list)) else None


_RE_PAR = re.compile(r"(-?\d{1,2}\.\d+),\s*(-?\d{1,3}\.\d+)")


def par_de_texto(texto):
    """'40.416775, -3.703790 ...' -> (40.416775, -3.70379) o None."""
    m = _RE_PAR.search(str(texto or ""))
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))
    return (lat, lon) if -90 <= lat <= 90 and -180 <= lon <= 180 else None


def enlaces_mapa(par):
    """Enlaces (solo el texto del enlace; no se consulta nada)."""
    lat, lon = par
    return [("Google Maps", f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"),
            ("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}"
                              f"#map=17/{lat:.6f}/{lon:.6f}")]


# ----------------------------------------------------------------------------
# Ubicación aproximada por IP (base local DB-IP City Lite)
# ----------------------------------------------------------------------------

DIAS_VIGENCIA = 45
_URL_DBIP = "https://download.db-ip.com/free/dbip-city-lite-{:%Y-%m}.mmdb.gz"
_PATRON = "dbip-city-lite-*.mmdb"
_lock = threading.Lock()
_lectores = {}
_ya_intentado = {"descarga": False}


def carpeta_geoip():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DahuaAuditor", "geoip")


def base_local(carpeta=None):
    """Ruta de la base más reciente que haya en la carpeta, o None."""
    archivos = sorted(glob.glob(os.path.join(carpeta or carpeta_geoip(), _PATRON)))
    return archivos[-1] if archivos else None


def _meses_a_probar(hoy):
    anterior = (hoy.replace(day=1) - timedelta(days=1)).replace(day=1)
    return [hoy.replace(day=1), anterior]


def _descargar(url, destino, espera=30):
    import requests
    with requests.get(url, stream=True, timeout=espera,
                      headers={"User-Agent": "DahuaAuditor"}) as r:
        if r.status_code != 200:
            raise OSError(f"HTTP {r.status_code}")
        with open(destino, "wb") as f:
            for trozo in r.iter_content(1024 * 256):
                f.write(trozo)


def _abre(ruta):
    import maxminddb
    return maxminddb.open_database(ruta)


def asegurar_base(avisar=print, carpeta=None, hoy=None, descargar=None):
    """Devuelve la ruta de una base DB-IP usable (o None). La descarga solo si
    falta o tiene más de DIAS_VIGENCIA días; si no hay red sigue con la que
    haya. Solo se intenta una vez por ejecución."""
    carpeta = carpeta or carpeta_geoip()
    avisar = _aviso_seguro(avisar)
    actual = base_local(carpeta)
    if actual and time.time() - os.path.getmtime(actual) <= DIAS_VIGENCIA * 86400:
        return actual
    with _lock:
        if _ya_intentado["descarga"]:
            return base_local(carpeta)
        _ya_intentado["descarga"] = True
    descargar = descargar or _descargar
    import importlib.util
    if importlib.util.find_spec("maxminddb") is None:
        avisar("[i] Ubicación por IP: falta el paquete 'maxminddb'; se omite.")
        return actual
    avisar("[i] Ubicación por IP: " + ("actualizando" if actual else "descargando")
           + " la base gratuita DB-IP City Lite (una vez cada 45 días)...")
    try:
        os.makedirs(carpeta, exist_ok=True)
    except OSError as e:
        avisar(f"[i] Ubicación por IP: no se pudo crear {carpeta} ({e}); se omite.")
        return actual
    ultimo_error = None
    for mes in _meses_a_probar(hoy or date.today()):
        url = _URL_DBIP.format(mes)
        nombre = os.path.basename(url)[:-3]
        gz = os.path.join(carpeta, nombre + ".gz.tmp")
        tmp = os.path.join(carpeta, nombre + ".tmp")
        try:
            descargar(url, gz)
            with gzip.open(gz, "rb") as fi, open(tmp, "wb") as fo:
                shutil.copyfileobj(fi, fo, 1024 * 1024)
            _abre(tmp).close()  # que sea una base válida
            final = os.path.join(carpeta, nombre)
            with _lock:
                _cerrar_lectores()
                os.replace(tmp, final)
                os.utime(final)
                for viejo in glob.glob(os.path.join(carpeta, _PATRON)):
                    if os.path.normcase(viejo) != os.path.normcase(final):
                        try:
                            os.remove(viejo)
                        except OSError:
                            pass
        except Exception as e:  # sin red, mes aún no publicado, archivo roto...
            ultimo_error = e
            log.debug("DB-IP %s: %s", url, e, exc_info=True)
        else:
            avisar(f"[i] Base DB-IP lista: {final}")
            return final
        finally:
            for f in (gz, tmp):
                try:
                    os.remove(f)
                except OSError:
                    pass
    avisar(f"[i] Ubicación por IP: no se pudo descargar la base ({ultimo_error}); "
           + ("se usa la anterior." if actual else "se omite este dato."))
    return actual


def _aviso_seguro(avisar):
    """Un aviso que no se pueda mostrar (consola sin UTF-8) no corta nada."""
    def aviso(texto):
        try:
            avisar(texto)
        except Exception:
            log.info("%s", texto)
    return aviso


def _cerrar_lectores():
    for lector in _lectores.values():
        try:
            lector.close()
        except Exception:
            pass
    _lectores.clear()


def _nombre(nodo):
    nombres = (nodo or {}).get("names") or {}
    nombre = nombres.get("es") or nombres.get("en") or next(iter(nombres.values()), None)
    # DB-IP da algunos países en español con el artículo al estilo ISO:
    # "Estados Unidos de América (los)".
    return re.sub(r"\s*\((?:el|la|los|las)\)$", "", nombre) if nombre else nombre


def ubicacion_por_ip(ip, ruta=None):
    """{'pais', 'region', 'ciudad', 'lat', 'lon'} de una IP pública, o None
    (IP privada, sin base, sin dato)."""
    try:
        if not ipaddress.ip_address(str(ip).strip()).is_global:
            return None
    except ValueError:
        return None
    ruta = ruta or base_local()
    if not ruta or not os.path.exists(ruta):
        return None
    try:
        with _lock:
            lector = _lectores.get(ruta)
            if lector is None:
                lector = _lectores[ruta] = _abre(ruta)
            registro = lector.get(str(ip).strip())
    except Exception:
        log.debug("Consulta DB-IP de %s falló", ip, exc_info=True)
        return None
    if not registro:
        return None
    loc = registro.get("location") or {}
    subdiv = registro.get("subdivisions") or [{}]
    datos = {"pais": _nombre(registro.get("country")), "region": _nombre(subdiv[0]),
             "ciudad": _nombre(registro.get("city")),
             "lat": loc.get("latitude"), "lon": loc.get("longitude")}
    return datos if any(datos.values()) else None


def texto_ubicacion_ip(ip, ruta=None, sin_confirmar=False):
    datos = ubicacion_por_ip(ip, ruta)
    if not datos:
        return None
    lugar = ", ".join(dict.fromkeys(filter(None, (datos["ciudad"], datos["region"],
                                                  datos["pais"])))) or "sin nombre"
    if datos["lat"] is not None and datos["lon"] is not None:
        lugar += f" ({datos['lat']:.4f}, {datos['lon']:.4f})"
    if isinstance(sin_confirmar, str) and sin_confirmar:
        origen = f"IP {ip}, {sin_confirmar}"  # p. ej. la de la red del PC
    else:
        origen = f"IP {ip}" + (" sin confirmar" if sin_confirmar else "")
    return f"{lugar} — {AVISO_IP}; {origen}"
