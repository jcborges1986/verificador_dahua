// lanzador_portable.cs - El portable de verificación en un solo .exe (opción 24 del Auditor).
//
// portable.py pega detrás de este lanzador el portable comprimido en .zip y, al final,
// 16 bytes: "DHVERIF1" + la posición (int64, little-endian) donde empieza el .zip.
//
// Al abrirlo:
//   1. descomprime el portable en %TEMP%\DahuaVerificador_xxxxxxxx (aviso "Preparando...");
//   2. abre VerificadorDahua.exe de esa carpeta con DAHUA_PORTABLE_DATOS = la carpeta de este
//      .exe: los resultados, los logs y la lista de CVE actualizada quedan junto al .exe
//      (y DAHUA_PORTABLE_EXE = este .exe, para su huella SHA-256 en «Acerca de»);
//   3. al cerrarse, cierra lo que quedó abierto de esa carpeta (túneles dh-fwd) y la borra.
// Las carpetas de veces anteriores que quedaron (corte de luz, programa matado) se borran al
// arrancar, salvo las que estén en uso (las protege el archivo _en_uso.lock).
//
// Firma digital (Authenticode): signtool añade la firma AL FINAL del archivo, detrás de la
// cola. Por eso la cola se busca justo antes de la tabla de certificados que indica la
// cabecera PE (FinDelPaquete), no en los últimos 16 bytes del archivo. La firma cubre el
// .zip pegado: si alguien cambia un solo byte del portable, Windows la da por rota.
//
// --solo-extraer CARPETA: solo descomprime (para las pruebas).
//
// Lo compila build.bat (o portable.py) con el csc.exe que trae Windows (.NET Framework 4.5+):
//   csc /target:winexe /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll
//       /r:System.Windows.Forms.dll /r:System.Drawing.dll lanzador_portable.cs
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Windows.Forms;

// Datos de versión del .exe (Propiedades > Detalles): sin ellos sale 0.0.0.0, sin producto
// ni autor, y los antivirus por aprendizaje automático lo puntúan peor. Los mismos valores
// que tools/version_info.py (para el .exe de PyInstaller); una prueba lo comprueba.
[assembly: AssemblyTitle("Verificador Dahua - comprobación de seguridad de equipos Dahua (solo lectura)")]
[assembly: AssemblyDescription("Verificador Dahua - comprobación de seguridad de equipos Dahua (solo lectura)")]
[assembly: AssemblyCompany("Juan Borges")]
[assembly: AssemblyProduct("Verificador Dahua")]
[assembly: AssemblyCopyright("Copyright (C) 2026 Juan Borges. GPL-3.0")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: AssemblyInformationalVersion("1.0.0.0")]

static class Lanzador
{
    const string MARCA = "DHVERIF1";
    const string PREFIJO = "DahuaVerificador_";
    const string CANDADO = "_en_uso.lock";

    // Las DLL que se carguen por nombre, solo de System32 y de la carpeta del programa:
    // nunca del directorio actual (el USB o la carpeta de Descargas).
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetDefaultDllDirectories(uint flags);
    const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    // El verificador es otro proceso: sin este permiso, Windows no le deja ponerse
    // delante y su ventana se abría detrás de los demás programas (visto 10/12/2026).
    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int idProceso);

    [STAThread]
    static int Main(string[] args)
    {
        try { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32); } catch { }
        string yo = Application.ExecutablePath;
        if (args.Length == 2 && args[0] == "--solo-extraer")
        {
            try { Extraer(yo, args[1]); return 0; }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }
        Application.EnableVisualStyles();
        if (EsLanzadorVacio(yo))
        {
            MessageBox.Show(AVISO_VACIO, "Verificador Dahua", MessageBoxButtons.OK,
                            MessageBoxIcon.Information);
            return 1;
        }
        LimpiarAnteriores();
        string destino = Path.Combine(Path.GetTempPath(),
                                      PREFIJO + Guid.NewGuid().ToString("N").Substring(0, 8));
        FileStream candado = null;
        try
        {
            Directory.CreateDirectory(destino);
            candado = new FileStream(Path.Combine(destino, CANDADO), FileMode.Create,
                                     FileAccess.ReadWrite, FileShare.None);
            Exception error = ExtraerConAviso(yo, destino);
            if (error != null)
            {
                MessageBox.Show("No se pudo preparar el Verificador Dahua:\n\n" + error.Message +
                                "\n\nComprueba que hay espacio libre en el disco y que el antivirus " +
                                "no lo está bloqueando.", "Verificador Dahua",
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            var psi = new ProcessStartInfo(Path.Combine(destino, "VerificadorDahua.exe"));
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.WorkingDirectory = destino;
            psi.EnvironmentVariables["DAHUA_PORTABLE_DATOS"] = Path.GetDirectoryName(yo);
            // Para «Acerca de»: la huella SHA-256 es la de este .exe, no la del de dentro.
            psi.EnvironmentVariables["DAHUA_PORTABLE_EXE"] = yo;
            using (Process p = Process.Start(psi))
            {
                AllowSetForegroundWindow(p.Id);
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show("No se pudo abrir el Verificador Dahua:\n\n" + ex.Message,
                            "Verificador Dahua", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            if (candado != null) candado.Dispose();
            Borrar(destino);
        }
    }

    // Descomprime en un hilo mientras se ve el aviso "Preparando...".
    static Exception ExtraerConAviso(string yo, string destino)
    {
        Exception error = null;
        var f = new Form();
        f.Text = "Verificador Dahua";
        f.FormBorderStyle = FormBorderStyle.FixedDialog;
        f.StartPosition = FormStartPosition.CenterScreen;
        f.MaximizeBox = false;
        f.MinimizeBox = false;
        f.ControlBox = false;
        f.ClientSize = new Size(380, 96);
        f.BackColor = Color.White;
        var texto = new Label();
        texto.Text = "Preparando el Verificador Dahua...\nTarda unos segundos; al cerrarlo no queda nada en este PC.";
        texto.Font = new Font("Segoe UI", 9.5f);
        texto.SetBounds(16, 14, 350, 40);
        var barra = new ProgressBar();
        barra.Style = ProgressBarStyle.Marquee;
        barra.MarqueeAnimationSpeed = 30;
        barra.SetBounds(16, 60, 348, 18);
        f.Controls.Add(texto);
        f.Controls.Add(barra);
        f.Shown += delegate
        {
            var hilo = new Thread(delegate ()
            {
                try { Extraer(yo, destino); }
                catch (Exception ex) { error = ex; }
                f.BeginInvoke((MethodInvoker)delegate { f.Close(); });
            });
            hilo.IsBackground = true;
            hilo.Start();
        };
        Application.Run(f);
        return error;
    }

    // El lanzador tal como lo compila build.bat (bin\lanzador_portable.bin), sin el portable
    // pegado: pesa unos KB. Un portable cortado al copiarlo pesa megas: ese sí es una copia
    // incompleta.
    const long TAMANO_MAX_VACIO = 1024 * 1024;
    const string AVISO_VACIO =
        "Este es el lanzador vacío del Verificador Dahua.\n\n" +
        "Para usarlo, genera el portable con:\n    python tools\\generar_portable.py\n\n" +
        "Para abrir el verificador sin portable, usa:\n" +
        "    dist\\VerificadorDahua\\verificador\\VerificadorDahua.exe";

    static bool EsLanzadorVacio(string yo)
    {
        try
        {
            using (var fs = new FileStream(yo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (fs.Length > TAMANO_MAX_VACIO) return false;
                long fin = FinDelPaquete(fs);
                if (fin < 16) return true;
                var cola = new byte[16];
                fs.Seek(fin - 16, SeekOrigin.Begin);
                return fs.Read(cola, 0, 16) != 16 || Encoding.ASCII.GetString(cola, 0, 8) != MARCA;
            }
        }
        catch { return false; }   // que lo diga Extraer, con su error
    }

    static void Extraer(string yo, string destino)
    {
        if (EsLanzadorVacio(yo)) throw new InvalidDataException(AVISO_VACIO);
        using (var fs = new FileStream(yo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            long fin = FinDelPaquete(fs);
            if (fin < 16) throw new InvalidDataException("no lleva el portable dentro (¿copia incompleta?)");
            var cola = new byte[16];
            fs.Seek(fin - 16, SeekOrigin.Begin);
            if (fs.Read(cola, 0, 16) != 16 || Encoding.ASCII.GetString(cola, 0, 8) != MARCA)
                throw new InvalidDataException("no lleva el portable dentro (¿copia incompleta?)");
            long inicio = BitConverter.ToInt64(cola, 8);
            long largo = fin - 16 - inicio;
            if (inicio <= 0 || largo <= 0) throw new InvalidDataException("el archivo está dañado");
            Directory.CreateDirectory(destino);
            // Python (zipfile) guarda las posiciones contadas desde el principio del .exe,
            // como los autoextraíbles de siempre: se lee el .exe entero menos los 16 bytes
            // de la cola, no solo desde 'inicio'.
            using (var zip = new ZipArchive(new Trozo(fs, 0, fin - 16), ZipArchiveMode.Read))
            {
                string raiz = Path.GetFullPath(destino) + Path.DirectorySeparatorChar;
                foreach (ZipArchiveEntry e in zip.Entries)
                {
                    string ruta = Path.GetFullPath(Path.Combine(destino, e.FullName));
                    if (!ruta.StartsWith(raiz, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("ruta no válida en el paquete: " + e.FullName);
                    if (e.FullName.EndsWith("/")) { Directory.CreateDirectory(ruta); continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(ruta));
                    e.ExtractToFile(ruta, true);
                }
            }
        }
    }

    // Dónde acaba el portable pegado (justo detrás de su cola de 16 bytes):
    // - sin firmar, al final del archivo;
    // - firmado, donde empieza la tabla de certificados de la cabecera PE (directorio
    //   de seguridad, el n.º 4: su "dirección" es una posición en el archivo). signtool
    //   puede dejar hasta 7 ceros de relleno antes de la firma: se busca la marca ahí.
    // -1 si no encuentra la marca.
    static long FinDelPaquete(FileStream fs)
    {
        long fin = fs.Length;
        var br = new BinaryReader(fs);
        if (fs.Length >= 0x40)
        {
            fs.Seek(0x3C, SeekOrigin.Begin);
            long pe = br.ReadUInt32();
            if (pe > 0 && pe + 24 + 2 <= fs.Length)
            {
                fs.Seek(pe, SeekOrigin.Begin);
                if (br.ReadUInt32() == 0x00004550)   // "PE\0\0"
                {
                    long opcional = pe + 24;
                    fs.Seek(opcional, SeekOrigin.Begin);
                    ushort magia = br.ReadUInt16();
                    long directorios = opcional + (magia == 0x20B ? 112 : 96);
                    long seguridad = directorios + 4 * 8;
                    if (seguridad + 8 <= fs.Length)
                    {
                        fs.Seek(seguridad, SeekOrigin.Begin);
                        long dir = br.ReadUInt32();
                        long tam = br.ReadUInt32();
                        if (dir > 0 && tam > 0 && dir + tam <= fs.Length && dir < fin) fin = dir;
                    }
                }
            }
        }
        var marca = Encoding.ASCII.GetBytes(MARCA);
        var buf = new byte[16 + 7];
        for (int relleno = 0; relleno <= 7; relleno++)
        {
            long cola = fin - relleno - 16;
            if (cola < 0) break;
            fs.Seek(cola, SeekOrigin.Begin);
            int n = fs.Read(buf, 0, 16 + relleno);
            if (n != 16 + relleno) break;
            bool ok = true;
            for (int i = 0; i < 8 && ok; i++) ok = buf[i] == marca[i];
            for (int i = 16; i < 16 + relleno && ok; i++) ok = buf[i] == 0;
            if (ok) return fin - relleno;
        }
        return -1;
    }

    // Cierra lo que siga abierto desde esa carpeta (túneles dh-fwd) y la borra.
    static void Borrar(string carpeta)
    {
        if (!Directory.Exists(carpeta)) return;
        string raiz = Path.GetFullPath(carpeta) + Path.DirectorySeparatorChar;
        for (int intento = 0; intento < 20; intento++)
        {
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string ruta = p.MainModule.FileName;
                    if (ruta.StartsWith(raiz, StringComparison.OrdinalIgnoreCase)) p.Kill();
                }
                catch { }
                finally { p.Dispose(); }
            }
            try { Directory.Delete(carpeta, true); return; }
            catch { Thread.Sleep(500); }
        }
    }

    // Restos de veces anteriores que no estén en uso.
    static void LimpiarAnteriores()
    {
        try
        {
            foreach (string d in Directory.GetDirectories(Path.GetTempPath(), PREFIJO + "*"))
            {
                try
                {
                    string c = Path.Combine(d, CANDADO);
                    if (File.Exists(c))
                    {
                        using (new FileStream(c, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
                    }
                    Directory.Delete(d, true);
                }
                catch { }
            }
        }
        catch { }
    }
}

// Un trozo de otro Stream (el .zip pegado detrás del lanzador), para leerlo sin copiarlo.
class Trozo : Stream
{
    readonly Stream baseStream;
    readonly long inicio, largo;
    long pos;

    public Trozo(Stream s, long inicio, long largo)
    {
        baseStream = s; this.inicio = inicio; this.largo = largo;
    }
    public override bool CanRead { get { return true; } }
    public override bool CanSeek { get { return true; } }
    public override bool CanWrite { get { return false; } }
    public override long Length { get { return largo; } }
    public override long Position { get { return pos; } set { pos = value; } }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count)
    {
        long quedan = largo - pos;
        if (quedan <= 0) return 0;
        if (count > quedan) count = (int)quedan;
        baseStream.Position = inicio + pos;
        int n = baseStream.Read(buffer, offset, count);
        pos += n;
        return n;
    }
    public override long Seek(long offset, SeekOrigin origin)
    {
        if (origin == SeekOrigin.Begin) pos = offset;
        else if (origin == SeekOrigin.Current) pos += offset;
        else pos = largo + offset;
        return pos;
    }
    public override void SetLength(long value) { throw new NotSupportedException(); }
    public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
}
