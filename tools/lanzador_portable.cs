// lanzador_portable.cs - El portable de verificación en un solo .exe (opción 24 del Auditor).
//
// portable.py pega detrás de este lanzador el portable comprimido en .zip y, al final,
// 16 bytes: "DHVERIF1" + la posición (int64, little-endian) donde empieza el .zip.
//
// Al abrirlo:
//   1. descomprime el portable en VerificadorDahua_programa\<huella> JUNTO A ESTE .EXE (si ahí
//      no se puede escribir, en %LOCALAPPDATA%\Verificador Dahua\programa\<huella>), con el
//      aviso "Preparando..." solo la primera vez. NO en %TEMP%: un .exe que descomprime en
//      %TEMP% lo que lleva dentro, lo ejecuta y lo borra es lo que hace un «dropper», y los
//      antivirus por aprendizaje automático lo marcaban (Microsoft Defender
//      Program:Win32/Wacapew.C!ml, VirusTotal 11/12/2026). <huella> = SHA-256 del portable
//      pegado: otra versión, otra carpeta;
//   2. las veces siguientes la reutiliza si sus archivos siguen intactos (las huellas de cada
//      uno quedan en _extraido.ok al descomprimir y se comprueban al arrancar); si no, la
//      vuelve a descomprimir;
//   3. abre VerificadorDahua.exe de esa carpeta con DAHUA_PORTABLE_DATOS = la carpeta de este
//      .exe: los resultados, los logs y la lista de CVE actualizada quedan junto al .exe
//      (y DAHUA_PORTABLE_EXE = este .exe, para su huella SHA-256 en «Acerca de»);
//   4. al cerrarse, si nadie más la usa, cierra lo que quedó abierto de esa carpeta (túneles
//      dh-fwd). La carpeta se queda para la próxima vez.
// Las carpetas de otras versiones se borran al arrancar, salvo las que estén en uso (las
// protege el archivo _en_uso.lock, abierto mientras corre el programa).
//
// Firma digital (Authenticode): signtool añade la firma AL FINAL del archivo, detrás de la
// cola. Por eso la cola se busca justo antes de la tabla de certificados que indica la
// cabecera PE (FinDelPaquete), no en los últimos 16 bytes del archivo. La firma cubre el
// .zip pegado: si alguien cambia un solo byte del portable, Windows la da por rota.
//
// --solo-extraer CARPETA: solo descomprime (para las pruebas).
// --preparar CARPETA: prepara VerificadorDahua_programa dentro de CARPETA como al abrirlo
// (descomprime o reutiliza, limpia otras versiones) y escribe la carpeta usada (pruebas).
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
[assembly: AssemblyVersion("1.0.1.0")]
[assembly: AssemblyFileVersion("1.0.1.0")]
[assembly: AssemblyInformationalVersion("1.0.1.0")]

static class Lanzador
{
    const string MARCA = "DHVERIF1";
    const string PREFIJO = "DahuaVerificador_";   // carpetas de %TEMP% de versiones viejas
    const string CANDADO = "_en_uso.lock";
    const string LISTO = "_extraido.ok";
    const string PROGRAMA = "VerificadorDahua_programa";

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
        if (args.Length == 2 && args[0] == "--preparar")
        {
            try
            {
                string d = Preparar(yo, Path.Combine(args[1], PROGRAMA), false);
                Console.Out.WriteLine(d);
                return 0;
            }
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
        string destino = null;
        FileStream candado = null;
        try
        {
            try { destino = PrepararConAviso(yo); }
            catch (Exception error)
            {
                MessageBox.Show("No se pudo preparar el Verificador Dahua:\n\n" + error.Message +
                                "\n\nComprueba que hay espacio libre en el disco y que el antivirus " +
                                "no lo está bloqueando.", "Verificador Dahua",
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            candado = AbrirCandado(destino);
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
                AlTrabajo(p);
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
        }
    }

    // ------------------------------------------------------------ carpeta del programa

    // Dónde se descomprime: junto a este .exe; si ahí no se puede escribir (USB protegido,
    // Program Files), en %LOCALAPPDATA%. Nunca en %TEMP%.
    static string CarpetaBase(string yo)
    {
        string junto = Path.Combine(Path.GetDirectoryName(yo), PROGRAMA);
        try
        {
            Directory.CreateDirectory(junto);
            string prueba = Path.Combine(junto, "_escritura_" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(prueba, "");
            File.Delete(prueba);
            return junto;
        }
        catch
        {
            return Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData), "Verificador Dahua", "programa");
        }
    }

    // La carpeta lista para abrir el programa: la de esta versión si está intacta, o
    // recién descomprimida. Limpia las de otras versiones que no estén en uso.
    static string Preparar(string yo, string baseDir, bool conAviso)
    {
        Directory.CreateDirectory(baseDir);
        string huella = HuellaPaquete(yo);
        string destino = Path.Combine(baseDir, huella.Substring(0, 16));
        LimpiarOtrasVersiones(baseDir, destino);
        if (Intacta(destino)) return destino;
        if (Directory.Exists(destino) && !EnUso(destino)) BorrarCarpeta(destino);
        string temporal = destino + ".tmp" + Guid.NewGuid().ToString("N").Substring(0, 6);
        try
        {
            if (conAviso)
            {
                Exception error = ExtraerConAviso(yo, temporal);
                if (error != null) throw error;
            }
            else Extraer(yo, temporal);
            File.WriteAllText(Path.Combine(temporal, LISTO), Manifiesto(temporal), Encoding.UTF8);
            try { Directory.Move(temporal, destino); }
            catch (IOException)
            {
                // Otra copia del programa la preparó a la vez: vale la suya si está bien.
                if (!Intacta(destino)) throw;
            }
        }
        finally { BorrarCarpeta(temporal); }
        if (!Intacta(destino))
            throw new InvalidDataException("la carpeta del programa no quedó completa (" + destino + ")");
        return destino;
    }

    static string PrepararConAviso(string yo)
    {
        return Preparar(yo, CarpetaBase(yo), true);
    }

    // SHA-256 del portable pegado (sin la cola ni la firma): identifica la versión.
    static string HuellaPaquete(string yo)
    {
        using (var fs = new FileStream(yo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            long fin = FinDelPaquete(fs);
            if (fin < 16) throw new InvalidDataException("no lleva el portable dentro (¿copia incompleta?)");
            using (var sha = System.Security.Cryptography.SHA256.Create())
                return Hex(sha.ComputeHash(new Trozo(fs, 0, fin)));
        }
    }

    static string Hex(byte[] b)
    {
        var s = new StringBuilder(b.Length * 2);
        foreach (byte x in b) s.Append(x.ToString("x2"));
        return s.ToString();
    }

    static string HuellaArchivo(string ruta)
    {
        using (var fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return Hex(sha.ComputeHash(fs));
    }

    // Una línea por archivo: "huella ruta relativa".
    static string Manifiesto(string carpeta)
    {
        string raiz = Path.GetFullPath(carpeta).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var s = new StringBuilder();
        var archivos = Directory.GetFiles(carpeta, "*", SearchOption.AllDirectories);
        Array.Sort(archivos, StringComparer.OrdinalIgnoreCase);
        foreach (string a in archivos)
        {
            string rel = Path.GetFullPath(a).Substring(raiz.Length);
            if (rel == LISTO || rel == CANDADO) continue;
            s.Append(HuellaArchivo(a)).Append(' ').Append(rel).Append('\n');
        }
        return s.ToString();
    }

    // ¿Está completa y sin cambios? Cada archivo del manifiesto con su misma huella.
    static bool Intacta(string carpeta)
    {
        string listo = Path.Combine(carpeta, LISTO);
        if (!File.Exists(listo)) return false;
        try
        {
            int n = 0;
            foreach (string linea in File.ReadAllLines(listo, Encoding.UTF8))
            {
                if (linea.Length < 66) continue;
                string ruta = Path.Combine(carpeta, linea.Substring(65));
                if (!File.Exists(ruta) || HuellaArchivo(ruta) != linea.Substring(0, 64)) return false;
                n++;
            }
            return n > 0;
        }
        catch { return false; }
    }

    // El candado se abre compartido: varias copias del programa pueden usar la misma
    // carpeta; para borrarla hay que poder abrirlo en exclusiva (nadie la usa).
    static FileStream AbrirCandado(string carpeta)
    {
        return new FileStream(Path.Combine(carpeta, CANDADO), FileMode.OpenOrCreate,
                              FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
    }

    static bool EnUso(string carpeta)
    {
        string c = Path.Combine(carpeta, CANDADO);
        if (!File.Exists(c)) return false;
        try
        {
            using (new FileStream(c, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
            return false;
        }
        catch { return true; }
    }

    static void LimpiarOtrasVersiones(string baseDir, string actual)
    {
        try
        {
            foreach (string d in Directory.GetDirectories(baseDir))
            {
                if (string.Equals(Path.GetFullPath(d), Path.GetFullPath(actual),
                                  StringComparison.OrdinalIgnoreCase)) continue;
                // Las .tmp de otra copia que esté descomprimiendo ahora mismo: solo viejas.
                if (d.Contains(".tmp") && Directory.GetLastWriteTimeUtc(d) > DateTime.UtcNow.AddHours(-1)) continue;
                if (!EnUso(d)) BorrarCarpeta(d);
            }
        }
        catch { }
    }

    static void BorrarCarpeta(string carpeta)
    {
        for (int intento = 0; intento < 5 && Directory.Exists(carpeta); intento++)
        {
            try { Directory.Delete(carpeta, true); return; }
            catch { Thread.Sleep(300); }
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
        f.ClientSize = new Size(440, 104);
        f.BackColor = Color.White;
        var texto = new Label();
        texto.Text = "Preparando el Verificador Dahua (solo la primera vez)...\nSe guarda junto a este .exe, en " + PROGRAMA + ".";
        texto.Font = new Font("Segoe UI", 9.5f);
        texto.SetBounds(16, 14, 412, 44);
        var barra = new ProgressBar();
        barra.Style = ProgressBarStyle.Marquee;
        barra.MarqueeAnimationSpeed = 30;
        barra.SetBounds(16, 68, 408, 18);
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

    // El verificador y lo que abra (túneles dh-fwd) van en un trabajo (Job) de Windows con
    // «cerrar al cerrar el trabajo»: al salir el lanzador, Windows cierra lo que quede.
    // Antes se recorrían todos los procesos del PC para cerrar los de la carpeta, y eso
    // bastaba para que Microsoft Defender tomara el lanzador por un troyano
    // (Trojan:Win32/Wacatac.B!ml en VirusTotal, visto 12/12/2026); con el Job ya no.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr CreateJobObject(IntPtr atributos, string nombre);
    [DllImport("kernel32.dll")]
    static extern bool SetInformationJobObject(IntPtr job, int clase, ref LimitesJob info, int tam);
    [DllImport("kernel32.dll")]
    static extern bool AssignProcessToJobObject(IntPtr job, IntPtr proceso);

    [StructLayout(LayoutKind.Sequential)]
    struct LimitesJob
    {
        public long TiempoProceso, TiempoTrabajo;
        public uint Flags;
        public UIntPtr MinMem, MaxMem;
        public uint ProcesosActivos;
        public UIntPtr Afinidad;
        public uint Prioridad, Clase;
        public ulong L1, L2, L3, L4, L5, L6;
        public UIntPtr MemProceso, MemTrabajo, PicoProceso, PicoTrabajo;
    }

    static IntPtr trabajo = IntPtr.Zero;

    static void AlTrabajo(Process p)
    {
        try
        {
            if (trabajo == IntPtr.Zero)
            {
                trabajo = CreateJobObject(IntPtr.Zero, null);
                var info = new LimitesJob();
                info.Flags = 0x2000;   // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                SetInformationJobObject(trabajo, 9, ref info, Marshal.SizeOf(typeof(LimitesJob)));
            }
            AssignProcessToJobObject(trabajo, p.Handle);
        }
        catch { }
    }

    // Restos en %TEMP% de las versiones que descomprimían ahí, si no están en uso.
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
