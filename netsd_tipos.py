"""Tipos, constantes y estructuras del NetSDK de Dahua, y tablas de traducción
(tipo de equipo, estado de disco, resolución a megapíxeles...).

Separado de netsd.py (que lo reexporta con los mismos nombres): solo ctypes.
"""
import re
from ctypes import (
    c_char, c_byte, c_int, c_uint, c_ubyte, c_ushort, c_longlong, c_ulong,
    Structure,
)

# ==========================================
# TIPOS Y CONSTANTES NETSDK
# ==========================================
LLONG = c_longlong
BOOL = c_int
WORD = c_ushort
DWORD = c_ulong

NET_EM_CFG_SYSTEM_INFO = 0  # Configuración general / Sistema

# Modos de login (5º parámetro de CLIENT_LoginEx2), confirmados contra tu propio
# dhnetsdk.h:
#   EM_LOGIN_SPEC_CAP_TCP = 0   -> login TCP normal
#   EM_LOGIN_SPEC_CAP_P2P = 19  -> "web private login" (penetración de NAT)
# El 4 que usaba conectar_p2p() no aparece descrito en el header para esta
# función; era una suposición. Se deja como alternativa manual, no por defecto.
EM_LOGIN_SPEC_CAP_TCP = 0
EM_LOGIN_SPEC_CAP_P2P = 19

# CLIENT_SetOptimizeMode: modo para ajustar los tiempos de red antes de un
# login P2P. También sale del header: "the set for P2P network param,
# pParam's type is NET_PARAM*".
EM_OPT_TYPE_P2P_NETPARAM_V1 = 2

# ------------------------------------------------------------------
# DEVICE_NET_INFO_EX: struct real que usa el callback de
# CLIENT_StartSearchDevices (fSearchDevicesCB). Reconstruido campo por
# campo desde el dhnetsdk.h oficial del usuario (líneas 14320-14420),
# usando estos #define confirmados ahí mismo:
#   DH_MAX_STRING_LEN=128, DH_COMMON_STRING_64=64, DH_MAX_IPADDR_LEN=16,
#   DH_MACADDR_LEN=40, DH_MAX_URL_LEN=128, DH_DEV_SERIALNO_LEN=48,
#   DH_DEV_TYPE_LEN=32, DH_MACHINE_NAME_NUM=64, DH_USER_NAME_LENGTH_EX=16,
#   DH_DEV_CUSTOM_DEVICEID_LEN=24
# No hay ningún #pragma pack alrededor de esta struct en el header (los
# únicos pragma pack(4) del archivo están en otras zonas), así que se usa
# la alineación natural por defecto de ctypes en Windows x64, que coincide
# con la de MSVC para estos tipos.
#
# El callback real es:
#   typedef void (CALLBACK *fSearchDevicesCB)(DEVICE_NET_INFO_EX *pDevNetInfo, void* pUserData);
# (toma un PUNTERO A STRUCT, no 5 valores sueltos como tenía el código
# anterior — ese era el bug de fondo de la búsqueda por broadcast).
#
# byInitStatus (bits 0-1): 0 = equipo viejo/sin función de inicializar,
# 1 = SIN INICIALIZAR (de fábrica), 2 = ya inicializado.
# ------------------------------------------------------------------
DH_MAX_STRING_LEN = 128
DH_COMMON_STRING_64 = 64
DH_MAX_IPADDR_LEN = 16
DH_MACADDR_LEN = 40
DH_MAX_URL_LEN = 128
DH_DEV_SERIALNO_LEN = 48
DH_DEV_TYPE_LEN = 32
DH_MACHINE_NAME_NUM = 64
DH_USER_NAME_LENGTH_EX = 16
DH_DEV_CUSTOM_DEVICEID_LEN = 24


class DEVICE_NET_INFO_EX(Structure):
    _fields_ = [
        ("iIPVersion", c_int),
        ("szIP", c_char * 64),
        ("nPort", c_int),
        ("szSubmask", c_char * 64),
        ("szGateway", c_char * 64),
        ("szMac", c_char * DH_MACADDR_LEN),
        ("szDeviceType", c_char * DH_DEV_TYPE_LEN),
        ("byManuFactory", c_ubyte),
        ("byDefinition", c_ubyte),
        ("bDhcpEn", c_ubyte),          # bool de C++, 1 byte
        ("byReserved1", c_ubyte),
        ("verifyData", c_char * 88),
        ("szSerialNo", c_char * DH_DEV_SERIALNO_LEN),
        ("szDevSoftVersion", c_char * DH_MAX_URL_LEN),
        ("szDetailType", c_char * DH_DEV_TYPE_LEN),
        ("szVendor", c_char * DH_MAX_STRING_LEN),
        ("szDevName", c_char * DH_MACHINE_NAME_NUM),
        ("szUserName", c_char * DH_USER_NAME_LENGTH_EX),
        ("szPassWord", c_char * DH_USER_NAME_LENGTH_EX),
        ("nHttpPort", c_ushort),
        ("wVideoInputCh", c_ushort),
        ("wRemoteVideoInputCh", c_ushort),
        ("wVideoOutputCh", c_ushort),
        ("wAlarmInputCh", c_ushort),
        ("wAlarmOutputCh", c_ushort),
        ("bNewWordLen", c_int),        # BOOL de Windows = int, 4 bytes
        ("szNewPassWord", c_char * DH_COMMON_STRING_64),
        ("byInitStatus", c_ubyte),
        ("byPwdResetWay", c_ubyte),
        ("bySpecialAbility", c_ubyte),
        ("szNewDetailType", c_char * DH_COMMON_STRING_64),
        ("bNewUserName", c_int),       # BOOL
        ("szNewUserName", c_char * DH_COMMON_STRING_64),
        ("byPwdFindVersion", c_ubyte),
        ("szDeviceID", c_char * DH_DEV_CUSTOM_DEVICEID_LEN),
        ("dwUnLoginFuncMask", c_uint),
        ("szMachineGroup", c_char * DH_COMMON_STRING_64),
        ("emIPVersionFrom", c_int),
        ("szCountryCode", c_char * 3),
        ("byAbroadInfo", c_ubyte),
        ("cReserved", c_char * 4),
    ]


def _describir_definicion(byte_def):
    return {1: "Estándar (SD)", 2: "Alta definición (HD)"}.get(byte_def, "Desconocida")


def _describir_abroad_info(byte_abroad):
    return {0: "Desconocido", 1: "Continental (China)", 2: "Extranjero"}.get(byte_abroad, "Desconocido")


def _describir_reset_pwd(byte_reset):
    """byPwdResetWay: cada bit indica un método soportado para resetear la
    contraseña (solo tiene sentido una vez que el equipo está inicializado)."""
    if not byte_reset:
        return "Ninguno / No informado"
    metodos = []
    if byte_reset & 0x01:
        metodos.append("Celular")
    if byte_reset & 0x02:
        metodos.append("Correo")
    if byte_reset & 0x04:
        metodos.append("Archivo XML")
    if byte_reset & 0x08:
        metodos.append("Pregunta de seguridad")
    if byte_reset & 0x10:
        metodos.append("Cambio de celular")
    return ", ".join(metodos) if metodos else f"Desconocido (0x{byte_reset:02X})"


def _describir_tipo_dispositivo(codigo):
    """device_info.nDVRType (pese al nombre del campo) es un código genérico
    de tipo de equipo -- confirmado en el propio comentario del struct:
    'refer to NET_DEVICE_TYPE' -- y NO significa que sea necesariamente un
    DVR. Por ejemplo, el código 20 es NET_IPC_SERIAL (cámara IP), confirmado
    contra EM_A_NET_DEVICE_TYPE en tu entorno real."""
    try:  # el mismo enum que importa netsd.py; sin el wrapper del SDK, solo el código
        from NetSDK.SDK_Enum import EM_A_NET_DEVICE_TYPE
    except Exception:
        return f"Código {codigo}"
    try:
        nombre_crudo = EM_A_NET_DEVICE_TYPE(codigo).name
    except ValueError:
        return f"Desconocido ({codigo})"

    # Traducciones legibles para los tipos más comunes; el resto se muestra
    # con el nombre crudo del enum (que ya es bastante descriptivo en inglés).
    amigables = {
        "NET_IPC_SERIAL": "Cámara IP (IPC)",
        "NET_NVR_SERIAL": "NVR",
        "NET_IVSS": "IVSS (grabador con IA)",
        "NET_VTO_SERIAL": "Videoportero (VTO)",
        "NET_VTH_SERIAL": "Monitor de videoportero (VTH)",
        "NET_NVS_SERIAL": "NVS",
        "NET_PC_NVR": "NVR por software (PC-NVR)",
        # ITC = Intelligent Traffic Camera: cámara de tráfico / lectura de
        # matrículas (ej. DHI-ITC413-PW4D-IZ1), no control de acceso.
        "NET_ITC_SERIAL": "Cámara de tráfico / lectura de matrículas (ITC)",
    }
    if nombre_crudo in amigables:
        return amigables[nombre_crudo]
    # Los NET_DVR_* (p. ej. NET_DVR_MEPG4_SH2) son familias antiguas del SDK que
    # los XVR/DVR actuales siguen reportando: el nombre interno no dice nada útil.
    if nombre_crudo.startswith("NET_DVR"):
        return "Grabador DVR/XVR"
    return nombre_crudo


def _describir_estado_disco(byte_estado):
    """Según el propio comentario de SDK_STORAGE_DEVICE.byState en el wrapper:
    0-offline, 1-normal/en uso, 2..7 son estados de RAID."""
    return {
        0: "Fuera de línea",
        1: "Normal",
        2: "RAID activo",
        3: "RAID sincronizando",
        4: "RAID hot-spare",
        5: "RAID inválido",
        6: "RAID recreando",
        7: "RAID eliminado",
    }.get(byte_estado, f"Desconocido ({byte_estado})")


def _describir_init_status(byte_estado):
    """Traduce el byte byInitStatus a un texto legible. Usa solo los bits
    0-1 (los demás bits codifican otras cosas como conectividad a red
    pública/celular, que no nos interesan acá)."""
    estado = byte_estado & 0x03
    return {
        0: "Equipo antiguo (sin función de inicialización)",
        1: "SIN INICIALIZAR (de fábrica)",
        2: "Inicializado",
    }.get(estado, f"Desconocido (0x{byte_estado:02X})")

# DLL que el propio dhnetsdk.dll necesita cargar internamente para poder
# negociar P2P. Si faltan en la carpeta \dll, el login con modo 19 (o el 4)
# no tiene forma de completarse: no es un problema de credenciales ni de SN,
# es que dhnetsdk.dll no encuentra su propio soporte de P2P.
DLL_SOPORTE_P2P = ["P2PDll.dll", "p35114_sdk.dll", "dslalien.dll", "SIPClient.dll"]

# CLIENT_QueryDevState con este código pide la info de software/hardware.
# Se usa como plan B: en login P2P (modo 19) es frecuente que NET_DEVICEINFO_Ex
# vuelva vacío (el login en sí no la rellena) y que modelo/firmware haya que
# pedirlos aparte con esta llamada.
DH_DEVSTATE_SOFTWARE = 0x000F

# ==========================================
# ESTRUCTURAS NETSDK
# ==========================================
class NET_DEVICEINFO_EX(Structure):
    _fields_ = [
        ("sSerialNumber", c_char * 48),
        ("nAlarmInPortNum", c_int),
        ("nAlarmOutPortNum", c_int),
        ("nDiskNum", c_int),
        ("nDVRType", c_int),
        ("nChanNum", c_int),
        ("byLimitLoginTime", c_byte),
        ("byLeftLogTimes", c_byte),
        ("bReserved", c_byte * 2),
        ("nLockLeftTime", c_int),
        ("Reserved", c_char * 24),
    ]


class NET_PARAM(Structure):
    # También del header. Un 0 en cualquier campo significa "usar el valor
    # por defecto del SDK"; por eso se puede rellenar solo lo que interesa.
    _fields_ = [
        ("nWaittime", c_int),             # ms, defecto 5000
        ("nConnectTime", c_int),          # ms, defecto 1500
        ("nConnectTryNum", c_int),        # defecto 1
        ("nSubConnectSpaceTime", c_int),
        ("nGetDevInfoTime", c_int),       # ms, defecto 1000
        ("nConnectBufSize", c_int),
        ("nGetConnInfoTime", c_int),      # ms, defecto 1000
        ("nSearchRecordTime", c_int),
        ("nsubDisconnetTime", c_int),
        ("byNetType", c_ubyte),           # 0 = LAN, 1 = WAN
        ("byPlaybackBufSize", c_ubyte),
        ("bDetectDisconnTime", c_ubyte),
        ("bKeepLifeInterval", c_ubyte),
        ("nPicBufSize", c_int),
        ("bReserved", c_ubyte * 4),
    ]


class DHDEV_VERSION_INFO(Structure):
    # Estructura de salida de CLIENT_QueryDevState(DH_DEVSTATE_SOFTWARE, ...),
    # reconstruida de la documentación pública. Igual que NET_DEVICEINFO_EX,
    # no está verificada byte a byte contra tu versión exacta del SDK.
    _fields_ = [
        ("szDevSerialNo", c_char * 48),
        ("byDevType", c_char),
        ("szDevType", c_char * 32),
        ("nProtocalVer", c_int),
        ("szSoftWareVersion", c_char * 128),
        ("dwSoftwareBuildDate", c_uint),
        ("szPeripheralSoftwareVersion", c_char * 128),
        ("dwPeripheralSoftwareBuildDate", c_uint),
        ("szGeographySoftwareVersion", c_char * 128),
        ("dwGeographySoftwareBuildDate", c_uint),
        ("szHardwareVersion", c_char * 128),
        ("dwHardwareDate", c_uint),
        ("szWebVersion", c_char * 128),
        ("dwWebBuildDate", c_uint),
        ("reserved", c_char * 256),
    ]


# ==========================================
# EQUIVALENCIA DE RESOLUCIÓN A MEGAPÍXELES
# ==========================================
# Tabla de referencia pública de la industria (no viene del SDK, por eso no
# hace falta confirmarla contra un equipo real): nombres de perfil de
# resolución que usa Dahua (y la mayoría de marcas) y su equivalente en
# megapíxeles. Los valores en "D1"/"CIF"/etc. son analógicos y varían
# levemente entre PAL y NTSC; se deja el valor PAL (más común en la región)
# como referencia aproximada.
_RESOLUCIONES_A_PIXELES = {
    "QCIF": (176, 144), "CIF": (352, 288), "2CIF": (704, 288),
    "D1": (704, 576), "960H": (960, 576),
    "HD1": (960, 576), "HD3": (1280, 720),
    "720P": (1280, 720), "1.3M": (1280, 960),
    "1080P": (1920, 1080), "1080N": (1920, 1080), "2M": (1920, 1080),
    "3M": (2048, 1536), "4M": (2688, 1520), "5M": (2592, 1944),
    "6M": (3072, 2048), "8M": (3840, 2160), "4K": (3840, 2160),
    "12M": (4000, 3000),
}


def _no_aplica_si_camara_individual(num_canales, canales_detalle, estado_camaras):
    """El detalle de canales IP y el estado de cámaras conectadas son datos
    de un NVR/DVR: en una cámara sola (1 canal) esas consultas fallan siempre
    ("device not found com interface"), y mostrarlo como "No disponible"
    parecía un error. Solo se reemplaza cuando la consulta falló; si el
    equipo sí respondió, se deja su dato."""
    try:
        individual = int(num_canales) <= 1
    except (TypeError, ValueError):
        individual = False
    if not individual:
        return canales_detalle, estado_camaras
    if isinstance(canales_detalle, str) and canales_detalle.startswith("No disponible"):
        canales_detalle = "No aplica (cámara individual, sin canales IP)"
    if estado_camaras == "No disponible":
        estado_camaras = "No aplica (cámara individual)"
    return canales_detalle, estado_camaras


def _calcular_megapixeles(valor_resolucion):
    """A partir de un valor de resolución (ya sea 'AnchoxAlto' en píxeles, o
    un nombre de perfil conocido como '1080P'/'D1'/'4M'), calcula a cuántos
    megapíxeles equivale. Devuelve None si no lo reconoce (en vez de
    inventar un número), para no mostrar un dato falso."""
    if not valor_resolucion:
        return None
    texto = str(valor_resolucion).strip().upper()

    coincidencia = re.match(r"^(\d+)\s*[xX]\s*(\d+)$", texto)
    if coincidencia:
        ancho, alto = int(coincidencia.group(1)), int(coincidencia.group(2))
        return round((ancho * alto) / 1_000_000, 1)

    if texto in _RESOLUCIONES_A_PIXELES:
        ancho, alto = _RESOLUCIONES_A_PIXELES[texto]
        return round((ancho * alto) / 1_000_000, 1)

    return None
