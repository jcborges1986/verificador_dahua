# Seguridad y uso autorizado

*English summary below.*

## Uso autorizado

El Verificador Dahua es una herramienta de **auditoría defensiva**. Úsalo solo:

- en equipos que **te pertenezcan**, o
- con **autorización expresa de su dueño** (mejor por escrito), dentro de lo acordado.

Entrar o intentar entrar sin permiso en un equipo o sistema ajeno es delito en la mayoría
de los países (en España, art. 197 bis del Código Penal), aunque la contraseña sea la de
fábrica o el equipo esté abierto a internet. El autor no se hace responsable del mal uso.

Para ayudar a usarlo bien:

- **Solo mira.** No tiene código para cambiar contraseñas, cuentas, hora, firmware ni
  configuración, ni para revisar otros equipos de la red. Al compilar,
  `tools/fuente_verificador.py` vuelve a comprobarlo y para la compilación si aparece
  alguna orden que escriba en un equipo.
- **Revisar una red local pide escribir `AUTORIZO`** y deja anotado quién, para qué
  cliente y cuándo.
- **Los informes contienen datos sensibles del cliente** (IP, números de serie, usuarios,
  imágenes de las cámaras). Guárdalos con cuidado; el programa puede cifrarlos al cerrar
  (ver *Informes cifrados* en el [README](README.md)).

## Versiones con soporte

Solo la **última Release** publicada. Antes de avisar de un fallo, comprueba que sigue en
ella.

## Cómo avisar de un fallo de seguridad

Si encuentras un fallo de seguridad **en el propio Verificador** (por ejemplo, que pueda
escribir en un equipo, que filtre datos de los informes o que cargue DLL de donde no
debe):

- **No abras un issue público.** Usa **Security → Report a vulnerability** en este
  repositorio (aviso privado de GitHub) o el correo de «Acerca de» del programa.
- Cuenta qué versión usas, cómo reproducirlo y qué impacto tiene. No incluyas datos
  reales de clientes ni contraseñas.
- Intentaré contestar en unos días y avisar cuando esté corregido. Si quieres, se te
  cita en la corrección.

Los fallos **de los equipos Dahua** (cámaras, grabadores, firmware) no son de este
proyecto: avisa a Dahua por su programa de ciberseguridad
([Dahua PSIRT](https://www.dahuatech.com/about-dahua/trust-center/dahua-psirt)). Si afectan a cómo los
detecta el Verificador (una CVE que falta o que sale de más), sí puedes abrir un issue
normal.

---

## English summary

**Authorized use only.** This is a defensive, read-only audit tool. Use it only on
devices you own or with explicit (preferably written) permission from their owner.
Unauthorized access to third-party systems is a crime in most countries. The author is
not responsible for misuse. Reports contain sensitive client data: store them carefully
(they can be encrypted on close).

**Supported versions:** only the latest Release.

**Reporting a vulnerability in this tool:** do not open a public issue. Use
**Security → Report a vulnerability** (GitHub private reporting) or the e-mail shown in
the program's "About" window. Include version, steps to reproduce and impact, without
real client data or passwords. Vulnerabilities in Dahua devices themselves should be
reported to [Dahua's PSIRT](https://www.dahuatech.com/about-dahua/trust-center/dahua-psirt).
