<p align="center">
  <img src="docs/img/banner_en.svg" alt="Dahua Verifier: checks Dahua cameras, DVRs, XVRs and NVRs without changing anything" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jcborges1986/verificador_dahua/actions/workflows/pruebas.yml"><img src="https://img.shields.io/github/actions/workflow/status/jcborges1986/verificador_dahua/pruebas.yml?branch=main&label=tests" alt="Tests"></a>
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/github/v/release/jcborges1986/verificador_dahua?label=release&color=0f766e" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-1d4ed8" alt="GPL-3.0 license"></a>
  <img src="https://img.shields.io/badge/Windows-64--bit-0078D6" alt="64-bit Windows">
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/badge/VirusTotal-scan%20in%20release%20notes-394EFF?logo=virustotal&logoColor=white" alt="VirusTotal scan in the release notes"></a>
</p>

<p align="center">
  <a href="https://github.com/jcborges1986/verificador_dahua/releases/latest"><img src="https://img.shields.io/badge/Download%20for%20Windows-latest%20release-22c55e?style=for-the-badge&logo=windows&logoColor=white" alt="Download the latest release"></a>
</p>

<p align="center"><a href="README.md">Español</a> · <b>English</b></p>

A tool to **check, without changing anything**, whether Dahua cameras, DVRs, XVRs and
NVRs have known vulnerabilities or dangerous settings. Built to be carried on a USB stick
to a client's site: it opens with a double click, needs no installation and leaves no data
on their PC.

> **Read-only.** The verifier has no code to change passwords, accounts, time, firmware
> or device settings, nor to inspect other devices on the network: those functions do not
> exist in this repository, and at build time `tools/fuente_verificador.py` checks again
> and stops the build if any command that writes to a device shows up.

> **Use it only on devices you own or with the express permission of their owner.**
> To scan a local network the program asks you to type `AUTHORIZE` (`AUTORIZO` in Spanish) and
> records who, for which client and when. See [SECURITY.md](SECURITY.md) (authorized use
> and how to report a security issue).

![Local network scan: traffic light per device, CVEs and P2P without password](docs/img/en/network_scan.png)

<sub>Screenshots with sample data: the serial numbers, client and IP addresses are not
from real devices. The program runs in English or Spanish; these screenshots and the
sample report are from the English version.</sub>

## Quick start

1. **Download** the `.exe` (a single file) or the `.zip` (the same program as a folder)
   from the [latest release](https://github.com/jcborges1986/verificador_dahua/releases/latest).
   If your antivirus blocks the `.exe`, use the `.zip`; the release notes list its SHA-256
   hash and the VirusTotal scan.
2. **Double-click it**, no installation. The first time it asks you to accept Dahua's
   license and downloads the official NetSDK (about 31 MB; Internet is needed only that once).
3. **Pick what to check**: a serial number, an IP or domain, the devices on the local
   network, or a full audit with password. Results are saved in `reportes\` next to the
   program. The «Help» button opens the PDF manual.

## What it checks, at a glance

| Mode | What it looks at | Password? |
|---|---|:---:|
| **Serial number** | Whether it is online, whether it opens the P2P tunnel or gives video without a password, open Telnet | No |
| **IP or domain** | Which ports answer and who answers, whether it is a Dahua and its serial, video without credentials, Telnet, P2P without password and whether its access is open to the internet | No |
| **Local network** | Model, firmware, vulnerabilities (CVEs) by model and version, uninitialized devices, P2P without password | No (asks you to type `AUTHORIZE`) |
| **Full audit** | Word and PDF report: risk level, alerts with their fix, technical annex per device, what an attacker would see and a snapshot of each camera | Yes |

The vulnerability list comes from NVD (NIST) and CISA's KEV catalog, and can be updated from
the program. Each mode is described in detail under [What it does](#what-it-does).

---

## What it looks like

**By serial number** (Dahua P2P clouds): whether it is online, and whether it opens P2P or
gives video without a password.

![Check by serial number](docs/img/en/by_serial.png)

**By IP or domain** (public, local network or DDNS): which of the device's ports answer,
whether it is a Dahua and its serial, and whether its access is open to the internet.

![Check by IP](docs/img/en/by_ip.png)

**While it checks**, the log shows every step:

![Live log of the check](docs/img/en/live_log.png)

**Report of the full audit with password** (Word and PDF): cover page with the risk
level, what to do about it, technical annex per device, alerts with their fix, what an
attacker would see from the recorder, and a snapshot of each camera. The PDF is made
even on a PC without Microsoft Office or a PDF reader, and when it finishes the verifier
offers to open it.

<a href="docs/ejemplo/Sample_report.pdf"><img src="docs/img/en/report_cover.png" width="32%" alt="Cover page and client summary"></a>
<a href="docs/ejemplo/Sample_report.pdf"><img src="docs/img/en/report_alerts.png" width="32%" alt="Security alerts"></a>
<a href="docs/ejemplo/Sample_report.pdf"><img src="docs/img/en/report_attacker.png" width="32%" alt="What an attacker would see, and a snapshot of each camera"></a>

[Full sample report (PDF, 8 pages)](docs/ejemplo/Sample_report.pdf): a
made-up NVR, with drawn camera images (not photos of any real place); generated with
[`tools/informe_ejemplo.py --en`](tools/informe_ejemplo.py) using the same functions as a
real audit.

---

## What it does

1. **By serial number** (Dahua P2P clouds): whether the device is online, accepts the P2P
   tunnel without a password, gives video without credentials and has Telnet open.
2. **By IP or domain** (a public IP, a local network IP or a DDNS name, with `:port` if it
   is not the factory one), without a password: which ports answer and what answers on them
   (the recorder, the router or a proxy on your network), whether it is a Dahua and its
   serial number (from its web interface), video without credentials, Telnet and, with that
   serial, P2P without a password. On a public IP it warns if the device's own access
   (NetSDK or its web interface) is open to the internet; on the local network it also gets
   model, firmware and CVEs through the broadcast. By default it only tests the device's
   ports (Dahua's factory ones and the one you type); the ~100 typical ports of a public IP
   only if you tick it, since there may be other client devices behind the router and the
   permission must cover the whole IP.
3. **Devices on this local network** (broadcast discovery and, optionally, through the web
   interface of the whole segment): model, firmware, vulnerabilities (CVEs) that affect it
   by model and version, whether it is uninitialized and, by its serial, whether it has P2P
   without a password.
4. **Full audit with user and password** (by serial, IP or a list in Excel): the same as
   the Dahua Auditor report, but without offering fixes. Here the ~100 typical ports of its
   public IP are tested by default (with the password the owner gives permission); you can
   untick them, and then only the device's own ports are tested.
5. **Update the vulnerability list** (`cve_dahua.json`) from NVD (NIST) and CISA's KEV
   catalog.

Also:

- **Encrypted reports** (optional): on close, everything generated in `reportes\` is put
  into a `.dhcif` file encrypted with your public key. Only the public key goes on the USB
  stick: if it is lost, nobody can read the reports. They are opened on your PC with the
  private key or with a paper recovery sheet.
- **Portable single .exe**: a launcher (`tools/lanzador_portable.cs`) carries the verifier
  compressed inside and, the first time, unpacks it into `VerificadorDahua_programa` next to
  the .exe (not into %TEMP%); afterwards it reuses it if its files are intact. Results stay
  next to the .exe.
- **Hardened DLL loading**: DLLs are only searched for in the program folder and in
  System32, never in the current directory or in the PATH.
- **Trusted CVE list and `dh-fwd.exe`**: the .exe carries their SHA-256 hashes and only
  uses external copies (from the USB stick) if they match.
- **Spanish and English** interface.

## Requirements

- **64-bit Windows** (Dahua's NetSDK only exists for Windows).
- **Python 3.12 or later** from [python.org](https://www.python.org) (to run from source
  or build; the compiled .exe does not need Python).
- The packages in `requirements.txt`.
- Dahua's **official NetSDK for Python** (the `NetSDK` package and its DLLs). It is not on
  PyPI and **is not included in this repository**: it is Dahua software under its own
  license, not free software. You don't need to look for it by hand:
  - **when the verifier opens** from source, if its DLLs are missing, it tells you it is
    going to download the official NetSDK from Dahua's website (under its own license,
    separate from the GPL), asks you to accept, downloads it, checks its SHA-256 hash,
    puts its DLLs in `dll\`, installs the Python `NetSDK` package and restarts;
  - or, beforehand, once: **`descargar_sdk.bat`** (the same, from the console; `build.bat`
    also offers it if it is missing).

  If the download fails (Dahua changed the link, it asks for registration, there is no
  internet...), it explains how to do it by hand: download
  `General_NetSDK_Eng_Python_win64...` from
  [Dahua's SDK page](https://previous-depp.dahuasecurity.com/integration/guide/download/sdk)
  and run `descargar_sdk.bat --zip <.zip file>` (add `--sin-verificar` if it is another
  version). The expected version, link and hash are at the top of
  [`sdk_dahua.py`](sdk_dahua.py). `build.bat` then copies the DLLs into the build.

  **The compiled .exe does not carry anything from Dahua either**: neither the DLLs nor
  the Python `NetSDK` module (`build.bat` excludes it). It loads them from its `dll\`
  folder (the DLLs and `dll\python\NetSDK\`); if they are missing, the .exe downloads them
  the first time it opens (or with `VerificadorDahua.exe --instalar-sdk`). At the end,
  `build.bat` asks whether to prepare the `.zip` for the GitHub Release (`dist\Release\`),
  which ships without the `dll\` folder.
- **`sdk_extra\`** (optional, recommended): the P2P support DLLs of Dahua's NetSDK that
  some versions of the installed package lack (`P2PDll.dll`, `p35114_sdk.dll`,
  `dslalien.dll`, `SIPClient.dll` and, if you have them, `RootCert.cer`, `netServer.pem`,
  `public.pem`), 64-bit, taken from Dahua's NetSDK. They are not versioned (they are in
  `.gitignore`). See *Building*.
- **`bin\dh-fwd.exe`** (optional, for the P2P tunnel by serial number). Not included: see
  [terceros/dh-fwd/LEEME.md](terceros/dh-fwd/LEEME.md).
- **.NET Framework 4** (ships with Windows) to compile the launcher of the single-.exe
  portable.

## Installation

```bat
git clone <this repository's url> "verificador dahua"
cd "verificador dahua"
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
descargar_sdk.bat          :: Dahua's official NetSDK (or the verifier offers it on start)
```

## Usage

From source:

```bat
python verificador.py             :: the window
python verificador.py --consola   :: the text menu
```

Compiled (see below): double-click `dist\VerificadorDahua\verificador\VerificadorDahua.exe`
or the single-.exe portable you generate.

Results are saved in `reportes\` next to the program (or next to the portable's .exe).

### Encrypted reports

Once, on your PC:

```bat
python cifrado_informes.py generar                :: key pair (private key with password)
python cifrado_informes.py generar-recuperacion   :: paper recovery sheet (recommended)
```

The keys are stored in `%LOCALAPPDATA%\DahuaAuditor\` (never in the repository). Build
again with `build.bat` so that the verifier carries the public key inside. To open the
reports:

```bat
python cifrado_informes.py abrir <.dhcif file or folder> [destination]
python cifrado_informes.py abrir-recuperacion <.dhcif file or folder> [destination]
```

### Vulnerability list

`cve_dahua.json` comes with the repository. To update it:

```bat
python tools\actualizar_cve.py
```

## Building

```bat
build.bat
```

It leaves in `dist\VerificadorDahua\`:

```
verificador\VerificadorDahua.exe   (+ _internal, NetSDK dll and licenses)
bin\lanzador_portable.bin          (piece of the single-.exe portable; does not open)
bin\dh-fwd.exe                     (if you put it in bin\)
cve_dahua.json, licencias\, version.txt
```

And, next to it, **the portable in a single file: `dist\VerificadorDahua.exe`** (with its
hash `dist\VerificadorDahua.exe.sha256`), the one you copy to the USB stick. Each build
replaces it. It needs the launcher (`csc.exe`, .NET Framework 4); without it, `build.bat`
warns and only the folder is produced.

The folder program is `dist\VerificadorDahua\verificador\VerificadorDahua.exe`. The
launcher in `bin\` is named `.bin` because on its own it is useless: it is the piece the
portable is appended to in order to make the single-file .exe (if a launcher without the
portable inside is opened, it says it is the empty launcher and how to generate the
portable).

Steps: read-only trimming and internal hashes (`tools/fuente_verificador.py`),
version information of the .exe files (`tools/version_info.py`; the launcher carries the
same), PyInstaller, the `dll` folder with only the official NetSDK and Microsoft runtimes
(`tools/dll_verificador.py`), third-party credits and licenses
(`tools/licencias_terceros.py`) and the single-.exe portable
(`python tools\generar_portable.py --exe dist\VerificadorDahua.exe`; it encrypts the
reports if the compiled verifier knows how, unless `--sin-cifrar`).

**DLLs the NetSDK package lacks (`sdk_extra\`):** `tools/dll_verificador.py` first takes
everything from the installed NetSDK package (`NetSDK\Libs\win64`). Whatever is missing
(the P2P support DLLs that `dhnetsdk.dll` uses for P2P/Cloud login and the SDK
certificates) is looked for in the repository's `sdk_extra\` and, if set, in the folder of
the `DAHUA_SDK_EXTRA` variable (`set DAHUA_SDK_EXTRA=C:\path\to\NetSDK\win64`), and it says
where each one came from. Put there only the 64-bit ones from Dahua's NetSDK (never those
from ConfigTool). Without them the program works, but it warns on start and P2P login may
fail.

**Usage data is not lost when rebuilding:** if `dist\VerificadorDahua` has
`verificador\reportes`, `verificador\datos_pc`, `verificador\logs`, `reportes` or `logs`,
`build.bat` moves them to `dist\_datos_conservados\` and puts them back at the end (if the
build fails, on the next one). The portable never carries them.

Other portable formats (folder or .zip), asking for the destination:

```bat
python tools\generar_portable.py
```

**Code signing (optional):** with a code-signing certificate installed, put its thumbprint
in `FIRMA_CERT` before building (`set FIRMA_CERT=0123...`). It needs `signtool.exe`
(Windows SDK).

**PDF manual**, in English (`docs\Manual_Verificador_Portable_en.pdf`) and Spanish
(`docs\Manual_Verificador_Portable.pdf`): «Help» opens the one in the window's language and
`build.bat` copies both next to the program. They are built from `docs\manual\manual_en.html`
and `docs\manual\manual.html` with

```bat
powershell -ExecutionPolicy Bypass -File docs\manual\generar.ps1
```

For each language it opens the window with made-up sample data (it connects to nothing),
takes the screenshots, marks them, prints the PDF with Edge and also refreshes this README's
screenshots (`docs\img`). Build it before `build.bat` so the portable carries the new one.

## Tests

```bat
python -m pytest tests
```

Those that need the NetSDK, a display or Windows are skipped automatically if they are
not available. GitHub Actions runs them on every change (`.github/workflows/pruebas.yml`).

## Structure

```
verificador.py            the program (entry point)
netsd.py                  engine: connection to devices, checks and reports
netsd_tipos.py, netsd_diagnostico_p2p.py   parts of the engine
portable.py               text menu, check by serial and of the network, portable
ventana_portable.py       the window
movimiento_lateral.py     what can be seen from the recorder, only with what was already read
cifrado_informes.py       encrypted reports (.dhcif)
idioma.py, textos_en.json Spanish / English
cve_dahua.json            known vulnerabilities (NVD and CISA KEV)
tools\                    build, portable launcher, licenses
docs\manual\              the manual: text (manual.html), screenshots and PDF (generar.ps1)
terceros\dh_p2p\          Dahua P2P protocol (dh-p2p, MIT)
terceros\dh-fwd\          how to build dh-fwd.exe (not included)
tests\                    tests
```

The code, comments and file names are in Spanish.

## What this repository does not include

- **No Dahua DLL or library** (NetSDK): they are Dahua's proprietary software and are not
  redistributed here. Everyone installs the official package.
- **`dh-fwd.exe`**: it is built from its source.
- **Keys, certificates, reports, logs or client data**: they are in `.gitignore`. The
  serial numbers and IP addresses in the code and tests are examples.

## Relationship with the Dahua Auditor

This verifier started as the "verification portable" (option 24) of the Dahua Auditor,
the full tool by the same author, which can also fix settings. Here is only the part that
looks: some messages still say "Usa el Auditor" ("use the Auditor") for what it does not
do.

## License

Copyright (C) 2026 Juan Borges.

This program is free software: you can redistribute it and/or modify it under the terms
of the **GNU General Public License, version 3** (GPL-3.0), as published by the Free
Software Foundation, with an **additional permission** (section 7 of the GPL-3.0) to use
and distribute it together with Dahua's NetSDK libraries, which remain under Dahua's
license and do not become GPL. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY. Full text in [LICENSE](LICENSE) and the exception in
[LICENSE-EXCEPTION.txt](LICENSE-EXCEPTION.txt) (in Spanish and English; the English one
prevails in case of doubt).

Included third-party code keeps its license: `terceros/dh_p2p` (MIT) and the
documentation in `terceros/dh-fwd` (MIT). Dahua's NetSDK is not part of this repository.

## Credits

Author: **Juan Borges** — idea, design and testing with real devices. Code written with
the help of Claude (Anthropic).

- Find it useful? If you want to support it: [ko-fi.com/juanborges86](https://ko-fi.com/juanborges86)

It builds on the work of others:

- [khoanguyen-3fc/dh-p2p](https://github.com/khoanguyen-3fc/dh-p2p) — Dahua P2P protocol
  (MIT, © 2023 khoanguyen-3fc); adapted copy in `terceros/dh_p2p/`.
- [undervolter/dh-fwd](https://github.com/undervolter/dh-fwd) — P2P tunnel (MIT), run as
  a separate program.
- NVD (NIST) and CISA's KEV catalog — vulnerabilities. *This product uses data from the
  NVD API but is not endorsed or certified by the NVD.*
- DB-IP IP to City Lite (CC BY 4.0) — approximate IP location, local database.
  IP Geolocation by DB-IP (https://db-ip.com).
- Python libraries: requests, python-docx, openpyxl, psutil, cryptography, xmltodict,
  Pillow, pypdf, fpdf2, segno, maxminddb and PyInstaller, each under its own license
  (`tools/licencias_terceros.py` ships them with the compiled program).

Dahua, DMSS, SmartPSS and Easy4ip are trademarks of Zhejiang Dahua Technology Co., Ltd.
This project is not made or endorsed by Dahua.
