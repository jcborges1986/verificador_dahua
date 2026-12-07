"""
Túnel P2P (Dahua/Easy4IP) hacia el puerto NetSDK 37777 del equipo.

Copia adaptada de main.py (proyecto dh-p2p, licencia MIT) para el auditor:
- Reenvía un puerto local (por defecto 127.0.0.1:37777) al puerto remoto que
  se indique (por defecto 37777) en vez de fijo al 554 (RTSP).
- Escucha solo en 127.0.0.1 (main.py escuchaba en todas las interfaces).
- Siempre usa autenticación al armar el canal (equipos que responden 403
  DevPwd_InvalidSalt); la contraseña se pide sin mostrarla si no se pasa.
- Sin el modo debug que abría ffplay.

Igual que main.py: atiende UNA conexión a la vez y es experimental.

Uso:
    python tunel_37777.py -u admin SERIAL-EJEMPLO
    python tunel_37777.py -u admin -l 47777 SERIAL-EJEMPLO   (si el 37777 local está ocupado)
Después, en el auditor: opción 4 > IP 127.0.0.1 > puerto local elegido.
(SERIAL-EJEMPLO es un número de serie inventado; poné el del equipo real.)
"""
import argparse
import getpass
import random
import select
import socket
import sys
import time

from helpers import (
    CLOUDS,
    DEFAULT_CLOUD,
    UDP,
    PTCPPayload,
    get_auth,
    get_dec,
    get_device_info,
    get_enc,
    get_key,
    get_nonce,
    set_cloud,
)


def obtener_ip_publica(serial, username, password, cloud=DEFAULT_CLOUD, timeout=10.0):
    """Hace el handshake P2P (sin levantar el túnel) solo hasta leer la dirección
    pública del equipo (campo PubAddr de la respuesta del equipo) y la devuelve
    como IP (str), o None. Funciona tanto por directo como por relay, porque la
    PubAddr viene en la respuesta del equipo ANTES de cualquier NAT punch.

    Best-effort: ante cualquier error (equipo en otra nube, sin Info/randsalt,
    sin respuesta, etc.) devuelve None sin romper nada. Solo nubes de 'helpers'
    (easy4ip/amcrest); para DMSS no aplica."""
    main_remote = p2psrv_remote = device_remote = None
    try:
        if cloud not in CLOUDS:
            cloud = DEFAULT_CLOUD
        main_server, main_port = set_cloud(cloud)
        main_remote = UDP(main_server, main_port)
        main_remote.settimeout(timeout)
        main_remote.request("/probe/p2psrv")
        res = main_remote.request(f"/online/p2psrv/{serial}")
        us = res["data"]["body"].get("US")
        if not us:
            return None
        p2psrv_server, p2psrv_port = us.split(":")
        p2psrv_remote = UDP(p2psrv_server, int(p2psrv_port))
        p2psrv_remote.settimeout(timeout)
        p2psrv_remote.request(f"/probe/device/{serial}")
        p2psrv_remote.request(f"/info/device/{serial}", should_read=False)
        res = p2psrv_remote.read(return_error=True)
        p2psrv_remote.close()
        p2psrv_remote = None
        info = {}
        if res["code"] < 300:
            info = get_device_info(res["data"]["body"].get("Info")) or {}
        randsalt = info.get("randsalt", "")

        res = main_remote.request("/online/relay")
        relay_server, relay_port = res["data"]["body"]["Address"].split(":")
        relay_port = int(relay_port)

        device_remote = UDP(main_server, main_port)
        device_remote.settimeout(timeout)
        aid = random.randbytes(8)
        key = get_key(username, password, randsalt)
        nonce = get_nonce()
        laddr = get_enc(key, nonce, f"127.0.0.1:{device_remote.lport}")
        ipaddr = f"<IpEncrptV2>true</IpEncrptV2><LocalAddr>{laddr}</LocalAddr>"
        auth = get_auth(username, key, nonce, randsalt, laddr)
        device_remote.request(
            f"/device/{serial}/p2p-channel",
            f"<body>{auth}<Identify>{' '.join(f'{b:x}' for b in aid)}</Identify>"
            f"{ipaddr}<version>5.0.0</version></body>",
            should_read=False,
        )

        main_remote.rhost = relay_server
        main_remote.rport = relay_port
        res = main_remote.request("/relay/agent")
        token = res["data"]["body"]["Token"]
        agent_server, agent_port = res["data"]["body"]["Agent"].split(":")
        main_remote.rhost = agent_server
        main_remote.rport = int(agent_port)
        main_remote.request(f"/relay/start/{token}", "<body><Client>:0</Client></body>")

        # La respuesta real del equipo (con PubAddr) puede venir precedida de
        # varios "100 Trying". Si el equipo está ocupado (sesión del túnel recién
        # cerrado) manda "100 Trying" y no completa: por eso NO esperamos eterno,
        # y el reintento con más espera (en _ip_publica_sonda) le da otra chance.
        device_remote.settimeout(max(timeout, 12.0))
        res = device_remote.read(return_error=True)
        intentos = 0
        while res["code"] < 200 and intentos < 12:
            res = device_remote.read(return_error=True)
            intentos += 1
        if res["code"] >= 400:
            return None
        pub = res["data"]["body"].get("PubAddr", "")
        ip = pub.split(":")[0].strip() if pub else ""
        return ip or None
    except (Exception, SystemExit):
        # Los helpers hacen sys.exit() ante errores de protocolo (p.ej. 404 si
        # el equipo no está en esta nube); como la sonda corre en el proceso del
        # auditor, hay que atrapar SystemExit para no tumbarlo. Best-effort.
        return None
    finally:
        for s in (main_remote, p2psrv_remote, device_remote):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass


def servir(canal, socketserver, remote_port):
    """Bucle de servicio del túnel: acepta conexiones TCP locales y las relaya
    por 'canal' (el socket PTCP ya establecido). Lo usan los dos modos: en
    directo, canal es la conexión al equipo; en relay, la conexión al servidor
    agente. Varias conexiones a la vez, cada una en su 'realm' PTCP."""
    latido = b"\x13\x00\x00\x00" + b"\x00" * 8
    ultimo_latido = [time.time()]

    def latir_si_toca():
        if time.time() - ultimo_latido[0] >= 5:
            canal.request_ptcp(latido)
            ultimo_latido[0] = time.time()

    conexiones = {}     # realm -> {"sock", "conectado", "nombre", "a", "de"}
    por_socket = {}     # socket -> realm

    def cerrar(realm, motivo, avisar_equipo=True):
        c = conexiones.pop(realm, None)
        if c is None:
            return
        por_socket.pop(c["sock"], None)
        if avisar_equipo:
            canal.request_ptcp(
                b"\x12\x00\x00\x00" + realm.to_bytes(4, "big") + b"\x00\x00\x00\x00" + b"DISC"
            )
        try:
            c["sock"].close()
        except OSError:
            pass
        print(f"[túnel] {c['nombre']} cerrada ({motivo}); "
              f"auditor->equipo {c['a']} B, equipo->auditor {c['de']} B. "
              f"Abiertas: {len(conexiones)}")

    while True:
        latir_si_toca()
        leer = [socketserver, canal] + [c["sock"] for c in conexiones.values() if c["conectado"]]
        listos, _, _ = select.select(leer, [], [], 0.1)

        for s in listos:
            if s is socketserver:
                cliente, direccion = socketserver.accept()
                realm = random.randint(1, 0xFFFFFFFF)
                nombre = f"Conexión {direccion[1]}"
                conexiones[realm] = {"sock": cliente, "conectado": False, "nombre": nombre, "a": 0, "de": 0}
                por_socket[cliente] = realm
                print(f"[túnel] {nombre}: pidiendo el puerto {remote_port} al equipo...")
                canal.request_ptcp(
                    b"\x11\x00\x00\x00"
                    + realm.to_bytes(4, "big")
                    + b"\x00\x00\x00\x00"
                    + remote_port.to_bytes(4, "big")
                    + b"\x7f\x00\x00\x01",
                )

            elif s is canal:
                res = canal.read_ptcp()
                if len(res.body) == 0:
                    continue
                canal.request_ptcp()
                tipo = res.body[0]
                if tipo == 0x10:
                    p = PTCPPayload.parse(res.body)
                    c = conexiones.get(p.realm)
                    if c is None:
                        continue
                    c["de"] += len(p.payload)
                    try:
                        c["sock"].sendall(p.payload)
                    except OSError:
                        cerrar(p.realm, "el auditor ya no estaba")
                elif tipo == 0x12 and len(res.body) >= 12:
                    realm = int.from_bytes(res.body[4:8], "big")
                    estado = res.body[12:]
                    c = conexiones.get(realm)
                    if c is None:
                        continue
                    if estado.startswith(b"CONN"):
                        c["conectado"] = True
                        print(f"[túnel] {c['nombre']}: el equipo aceptó (CONN). Abiertas: {len(conexiones)}")
                    else:
                        cerrar(realm, f"el equipo la cerró ({estado!r})", avisar_equipo=False)

            else:
                realm = por_socket.get(s)
                if realm is None:
                    continue
                try:
                    data = s.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    cerrar(realm, "el auditor la cerró")
                    continue
                conexiones[realm]["a"] += len(data)
                for i in range(0, len(data), 4096):
                    canal.request_ptcp(bytes(PTCPPayload(realm, data[i:i + 4096])))


def _cartel_listo(local_port):
    print()
    print("=" * 60)
    print(f"TÚNEL LISTO: en el auditor usá la opción 4 con IP 127.0.0.1 y puerto {local_port}")
    print("No cierres esta ventana mientras dure la auditoría.")
    print("=" * 60)


def main(serial, username, password, local_port, remote_port, cloud=DEFAULT_CLOUD,
         modo="direct"):
    main_server, main_port = set_cloud(cloud)
    print(f"Using {cloud} cloud: {main_server}:{main_port}")

    socketserver = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # En Windows, SO_REUSEADDR deja que DOS túneles escuchen el mismo puerto
    # a la vez, y el auditor puede terminar conectado a uno viejo que ya no
    # atiende (visto real: el login venció sin que el túnel nuevo mostrara
    # "Conexión desde"). Con uso exclusivo, un segundo túnel falla al toque.
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        socketserver.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        socketserver.bind(("127.0.0.1", local_port))
    except OSError as e:
        print(f"No se pudo abrir 127.0.0.1:{local_port} ({e}).")
        print("¿Quedó abierta otra ventana del túnel? Cerrala (Ctrl+C) y probá de nuevo.")
        sys.exit(1)
    socketserver.listen(5)
    print(f"Listening on 127.0.0.1:{local_port} -> device port {remote_port}")

    main_remote = UDP(main_server, main_port)
    main_remote.request("/probe/p2psrv")
    res = main_remote.request(f"/online/p2psrv/{serial}")

    p2psrv_server, p2psrv_port = res["data"]["body"]["US"].split(":")
    p2psrv_remote = UDP(p2psrv_server, int(p2psrv_port))
    p2psrv_remote.request(f"/probe/device/{serial}")
    p2psrv_remote.request(f"/info/device/{serial}", should_read=False)
    res = p2psrv_remote.read(return_error=True)
    p2psrv_remote.close()

    info = {}
    if res["code"] < 300:
        info = get_device_info(res["data"]["body"].get("Info"))
    else:
        print("Could not read device info:", res["status"])
    randsalt = info.get("randsalt", "")
    print(f"Device info: {info}" if randsalt else "Device reported no salt, continuing without one.")

    res = main_remote.request("/online/relay")
    relay_server, relay_port = res["data"]["body"]["Address"].split(":")
    relay_port = int(relay_port)

    device_remote = UDP(main_server, main_port)

    aid = random.randbytes(8)
    key = get_key(username, password, randsalt)
    nonce = get_nonce()
    laddr = get_enc(key, nonce, f"127.0.0.1:{device_remote.lport}")
    ipaddr = f"<IpEncrptV2>true</IpEncrptV2><LocalAddr>{laddr}</LocalAddr>"
    auth = get_auth(username, key, nonce, randsalt, laddr)

    device_remote.request(
        f"/device/{serial}/p2p-channel",
        f"<body>{auth}<Identify>{' '.join(f'{b:x}' for b in aid)}</Identify>{ipaddr}<version>5.0.0</version></body>",
        should_read=False,
    )

    main_remote.rhost = relay_server
    main_remote.rport = relay_port
    res = main_remote.request("/relay/agent")
    token = res["data"]["body"]["Token"]
    agent_server, agent_port = res["data"]["body"]["Agent"].split(":")
    agent_port = int(agent_port)

    main_remote.rhost = agent_server
    main_remote.rport = agent_port
    main_remote.request(f"/relay/start/{token}", "<body><Client>:0</Client></body>")

    # La nube puede mandar varios "100 Trying" antes de la respuesta real del
    # equipo (visto real: dos seguidos); main.py solo esperaba uno de más.
    device_remote.settimeout(45)
    try:
        res = device_remote.read(return_error=True)
        while res["code"] < 200:
            res = device_remote.read(return_error=True)
    except socket.timeout:
        print("El equipo no respondió al pedido de canal P2P en 45 s.")
        sys.exit(1)
    finally:
        device_remote.settimeout(None)
    if res["code"] >= 400:
        print("Error:", res["status"])
        if res["code"] == 403:
            print("El equipo rechazó usuario/contraseña al armar el canal P2P.")
        sys.exit(1)

    nonce_dev = res["data"]["body"]["Nonce"]
    device_laddr = get_dec(key, nonce_dev, res["data"]["body"]["LocalAddr"])
    device_server, device_port = res["data"]["body"]["PubAddr"].split(":")
    device_port = int(device_port)
    device_remote.rhost = device_server
    device_remote.rport = device_port

    # Datos públicos del equipo (los ve la nube Easy4IP), para el reporte del
    # auditor: la IP pública real y los puertos de servicio del equipo.
    print(f"[túnel] DATOS ip_publica={device_server} "
          f"http={info.get('httpport', '')} netsdk={info.get('privport', '')} "
          f"rtsp={info.get('rtspport', '')} tls={info.get('tlsprivport', '')}", flush=True)

    main_remote.rhost = main_server
    main_remote.rport = main_port
    # Nonce FRESCO para el relay-channel: reusar el nonce del equipo da
    # DevPwd_InvalidNonce (visto real en firmware 6.7.30).
    auth = get_auth(username, key, get_nonce(), randsalt)
    main_remote.request(
        f"/device/{serial}/relay-channel",
        f"<body>{auth}<agentAddr>{agent_server}:{agent_port}</agentAddr></body>",
        should_read=False,
    )

    # A partir de acá main.py no imprimía nada (los paquetes PTCP solo se
    # muestran en debug) y cualquier lectura sin respuesta lo dejaba colgado
    # para siempre (visto real: quedó quieto tras "Server Nat Info!"). Se
    # numera cada etapa y se pone un límite de espera a cada lectura, para
    # saber exactamente dónde se corta.
    etapa = "inicio"

    def paso(nombre):
        nonlocal etapa
        etapa = nombre
        print(f"[túnel] {nombre}...", flush=True)

    def esperar(sock, segundos=15):
        sock.settimeout(segundos)

    def reintentar_ptcp(sock, enviar, es_ok, veces=8, timeout=4):
        """Reenvía un paquete PTCP hasta que la respuesta cumpla es_ok, o se
        agoten los intentos. El handshake es UDP y a veces se pierde un
        paquete en el último paso; reenviar (como hace la versión en Rust)
        lo hace mucho más confiable que mandar una sola vez."""
        sock.settimeout(timeout)
        for _ in range(veces):
            sock.request_ptcp(enviar)
            try:
                r = sock.read_ptcp()
            except socket.timeout:
                continue
            if es_ok(r):
                return True
            # Respuesta intermedia (latido, cuerpo vacío): se sigue probando.
        return False

    # ---- MODO RELAY ----
    # Para equipos detrás de NAT cerrado (no se puede conexión directa). Los
    # datos pasan por el servidor agente: no hay hole-punch ni intercambio de
    # "sign"; solo un SYN PTCP sobre la conexión al agente y a servir. Igual
    # que la versión en Rust cuando se usa --relay.
    if modo == "relay":
        paso("Modo relay: abriendo canal por el servidor agente")
        main_remote.rhost = agent_server
        main_remote.rport = agent_port
        main_remote.settimeout(20)
        try:
            main_remote.read()
            main_remote.request_ptcp(b"\x00\x03\x01\x00")
            main_remote.read_ptcp()
        except socket.timeout:
            print("\n[túnel] CORTADO en modo relay: el servidor agente no respondió a tiempo.")
            sys.exit(1)
        except Exception as e:
            print(f"\n[túnel] CORTADO en modo relay al abrir el canal: {e}")
            sys.exit(1)
        finally:
            main_remote.settimeout(None)
        _cartel_listo(local_port)
        servir(main_remote, socketserver, remote_port)
        return

    try:
        main_remote.rhost = agent_server
        main_remote.rport = agent_port
        esperar(main_remote)
        main_remote.read()

        paso("1/6 SYN con el servidor relay")
        main_remote.request_ptcp(b"\x00\x03\x01\x00")
        main_remote.read_ptcp()
        paso("2/6 Pidiendo firma al servidor relay")
        main_remote.request_ptcp(b"\x17\x00\x00\x00" + b"\x00\x00\x00\x00\x00\x00\x00\x00")
        res = main_remote.read_ptcp()
        while len(res.body) == 0:
            res = main_remote.read_ptcp()
        sign = res.body[12:]
        main_remote.request_ptcp()

        paso(f"3/6 Conexión directa con el equipo ({device_server}:{device_port})")
        aid = bytes(0xFF - b for b in aid)
        cookie = random.randbytes(4)
        trasn_id = random.randbytes(12)
        eaddr = device_port.to_bytes(2, "big") + socket.inet_aton(device_server)
        eaddr = bytes(0xFF - b for b in eaddr)
        device_remote.send(
            b"\xff\xfe\xff\xe7" + cookie + trasn_id + b"\x7f\xd5\xff\xf7" + aid
            + b"\xff\xfb\xff\xf7\xff\xfe" + eaddr
        )
        esperar(device_remote, 8)
        data = device_remote.recv()

        paso("4/6 Intercambio de direcciones con el equipo")
        rtrans_id = data[8:20]
        ip, port = device_laddr.split(":")
        eaddr = int(port).to_bytes(2, "big") + socket.inet_aton(ip)
        device_remote.send(
            b"\xfe\xfe\xff\xe7" + cookie + rtrans_id + b"\x7f\xd6\xff\xf7" + aid
            + b"\xff\xfb\xff\xf7\xff\xfe" + eaddr
        )
        # main.py esperaba un número exacto de respuestas acá (1 y después 5)
        # y se colgaba si el equipo mandaba menos (visto real: el paso 3
        # respondió y el 4 se quedó esperando). Se recibe lo que llegue en
        # una ventana corta, sin exigir una cantidad, y se sigue igual.
        def recibir_lo_que_llegue(segundos):
            device_remote.settimeout(segundos)
            recibidos = []
            try:
                while True:
                    recibidos.append(device_remote.recv())
            except socket.timeout:
                pass
            return recibidos

        primeros = recibir_lo_que_llegue(3)
        print(f"[túnel]    respuestas del equipo al intercambio: {len(primeros)}")
        data = (
            b"\xfe\xfe\xff\xf3" + cookie + rtrans_id + b"\x7f\xd6\xff\xf7" + aid
            + b"\xff\xfb\xff\xf7\xff\xfe" + b"\xa8\x13\x3f\x57\xfe\x37"
        )
        for _ in range(5):
            device_remote.send(data)
        confirmaciones = recibir_lo_que_llegue(3)
        print(f"[túnel]    confirmaciones del equipo: {len(confirmaciones)}")
        esperar(device_remote, 15)

        paso("5/6 SYN PTCP con el equipo")
        if not reintentar_ptcp(device_remote, b"\x00\x03\x01\x00",
                               lambda r: r.body == b"\x00\x03\x01\x00"):
            raise socket.timeout()

        paso("6/6 Autenticación PTCP con el equipo")
        if not reintentar_ptcp(device_remote, b"\x19\x00\x00\x00" + b"\x00" * 8 + sign,
                               lambda r: len(r.body) > 0 and r.body[0] == 0x1A):
            raise socket.timeout()
        # Respuesta final del cliente; si el equipo no contesta, no importa.
        device_remote.settimeout(4)
        device_remote.request_ptcp(b"\x1b\x00\x00\x00" + b"\x00" * 8)
        try:
            device_remote.read_ptcp()
        except socket.timeout:
            pass
    except socket.timeout:
        print(f"\n[túnel] CORTADO en la etapa '{etapa}': no llegó respuesta a tiempo.")
        if etapa.startswith(("3/6", "4/6")):
            print("        No se pudo abrir la conexión directa con el equipo (NAT del lado")
            print("        del equipo). Haría falta el modo relay, que esta versión no tiene.")
        sys.exit(1)
    except AssertionError as e:
        print(f"\n[túnel] CORTADO en la etapa '{etapa}': {e}")
        sys.exit(1)
    finally:
        main_remote.settimeout(None)
        device_remote.settimeout(None)

    _cartel_listo(local_port)
    servir(device_remote, socketserver, remote_port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("serial", help="Número de serie del equipo")
    parser.add_argument("-u", "--username", default="admin", help="Usuario del equipo (por defecto admin)")
    parser.add_argument("-p", "--password", help="Contraseña (si no se pasa, se pide sin mostrarla)")
    parser.add_argument("-l", "--local-port", type=int, default=37777, help="Puerto local (por defecto 37777)")
    parser.add_argument("-r", "--remote-port", type=int, default=37777, help="Puerto del equipo (por defecto 37777)")
    parser.add_argument("-c", "--cloud", choices=sorted(CLOUDS), default=DEFAULT_CLOUD)
    parser.add_argument("-m", "--modo", choices=["direct", "relay"], default="direct",
                        help="direct = conexión P2P directa; relay = por servidor agente (NAT cerrado)")
    args = parser.parse_args()

    password = args.password or getpass.getpass(f"Contraseña de {args.username}: ")
    main(args.serial, args.username, password, args.local_port, args.remote_port,
         args.cloud, args.modo)
