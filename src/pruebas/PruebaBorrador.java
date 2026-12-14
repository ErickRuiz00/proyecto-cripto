package pruebas;

import archivos.ArchivoCifrado;
import cifradores.AES;
import cifradores.CifradorBloque;
import cifradores.DES;
import cifradores.Hill;
import imagenes.ProcesadorImagen;
import imagenes.ResultadoCifrado;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;
import llaves.GestorLlaves;
import modos.TipoModo;
import motor.Algoritmo;
import motor.MotorCriptografico;
import utilidades.Relleno;
import utilidades.ResumenSHA256;

/** Comprobaciones ejecutables sin bibliotecas externas ni necesidad de -ea. */
public class PruebaBorrador {
    private static int comprobaciones;

    public static void main(String[] argumentos) throws Exception {
        probarVectoresConocidos();
        probarModos();
        Map<Algoritmo, String> llaves = new EnumMap<>(Algoritmo.class);
        for (Algoritmo algoritmo : Algoritmo.values()) {
            String llave = GestorLlaves.generar(algoritmo);
            GestorLlaves.validar(algoritmo, llave);
            llaves.put(algoritmo, llave);
        }
        probarLlavesInvalidas(llaves);
        probarIVIndicado(llaves);
        Path carpeta = Files.createTempDirectory("proyecto-cripto-pruebas-");
        try {
            probarImagenes(carpeta, llaves);
            probarArchivosInvalidos(carpeta, llaves);
        } finally {
            try (var archivos = Files.newDirectoryStream(carpeta)) {
                for (Path archivo : archivos) { Files.delete(archivo); }
            }
            Files.delete(carpeta);
        }
        System.out.println("Correcto: " + comprobaciones + " comprobaciones del Borrador 2.");
        System.out.println("48 combinaciones: BMP/PNG/JPG/JPEG x Hill/DES/AES/RSA x ECB/CBC/CFB.");
        System.out.println("RGB, Alpha, SHA-256, PNG, padding y exportacion/importacion verificados.");
    }

    private static void probarVectoresConocidos() {
        HexFormat hexadecimal = HexFormat.of();
        CifradorBloque aes = new AES(new SecretKeySpec(
                hexadecimal.parseHex("000102030405060708090a0b0c0d0e0f"), "AES"));
        byte[] originalAES = hexadecimal.parseHex("00112233445566778899aabbccddeeff");
        byte[] cifradoAES = hexadecimal.parseHex("69c4e0d86a7b0430d8cdb78070b4c55a");
        iguales(cifradoAES, aes.cifrarBloque(originalAES), "Vector AES");
        iguales(originalAES, aes.descifrarBloque(cifradoAES), "Vector inverso AES");
        CifradorBloque des = new DES(new SecretKeySpec(hexadecimal.parseHex("133457799bbcdff1"), "DES"));
        byte[] originalDES = hexadecimal.parseHex("0123456789abcdef");
        byte[] cifradoDES = hexadecimal.parseHex("85e813540f0ab405");
        iguales(cifradoDES, des.cifrarBloque(originalDES), "Vector DES");
        iguales(originalDES, des.descifrarBloque(cifradoDES), "Vector inverso DES");
        iguales(hexadecimal.parseHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                ResumenSHA256.calcular(new byte[] {97, 98, 99}), "Vector SHA-256");
    }

    private static void probarModos() throws Exception {
        Random aleatorio = new Random(2026);
        for (Algoritmo algoritmo : new Algoritmo[] {Algoritmo.HILL, Algoritmo.DES, Algoritmo.AES}) {
            String texto = GestorLlaves.generar(algoritmo);
            CifradorBloque cifrador = GestorLlaves.crearCifrador(algoritmo, texto);
            SecretKey llave = algoritmo == Algoritmo.HILL ? null : new SecretKeySpec(
                    java.util.Base64.getDecoder().decode(texto), algoritmo.name());
            for (TipoModo modo : TipoModo.values()) {
                byte[] iv = modo == TipoModo.ECB ? new byte[0] : new byte[cifrador.obtenerTamanoBloque()];
                aleatorio.nextBytes(iv);
                for (int longitud : new int[] {0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 257}) {
                    byte[] datos = new byte[longitud];
                    aleatorio.nextBytes(datos);
                    byte[] copiaDatos = datos.clone();
                    byte[] copiaIV = iv.clone();
                    byte[] cifrados = modo.crear().cifrar(datos, cifrador, iv);
                    iguales(datos, modo.crear().descifrar(cifrados, cifrador, iv), algoritmo + "/" + modo);
                    iguales(copiaDatos, datos, "No modificar entrada");
                    iguales(copiaIV, iv, "No modificar IV");
                    if (llave != null) {
                        String relleno = modo == TipoModo.CFB ? "NoPadding" : "PKCS5Padding";
                        Cipher referencia = Cipher.getInstance(algoritmo + "/" + modo + "/" + relleno);
                        if (modo == TipoModo.ECB) {
                            referencia.init(Cipher.ENCRYPT_MODE, llave);
                        } else {
                            referencia.init(Cipher.ENCRYPT_MODE, llave, new IvParameterSpec(iv));
                        }
                        iguales(referencia.doFinal(datos), cifrados, "Comparacion con JCE: " + algoritmo + "/" + modo);
                    }
                }
                if (modo != TipoModo.ECB) {
                    rechazar(() -> modo.crear().cifrar(new byte[3], cifrador, new byte[1]), "IV incorrecto");
                } else {
                    rechazar(() -> modo.crear().cifrar(new byte[3], cifrador, new byte[1]), "IV en ECB");
                }
                if (modo != TipoModo.CFB) {
                    rechazar(() -> modo.crear().descifrar(new byte[1], cifrador, iv), "Bloque truncado");
                    rechazar(() -> modo.crear().descifrar(new byte[0], cifrador, iv), "Cifrado vacio sin relleno");
                }
            }
        }
        rechazar(() -> Relleno.quitar(new byte[] {1, 2, 3, 2}, 2), "Relleno inconsistente");
        rechazar(() -> Relleno.quitar(new byte[] {1, 0}, 2), "Relleno cero");
    }

    private static void probarLlavesInvalidas(Map<Algoritmo, String> llaves) throws Exception {
        for (String texto : new String[] {"", "1 2 2 4", "256 0 0 1", "1 a 0 1", "1 2 3"}) {
            rechazar(() -> GestorLlaves.validar(Algoritmo.HILL, texto), "Llave Hill invalida");
        }
        for (String texto : new String[] {"", "%%%", "AA=="}) {
            rechazar(() -> GestorLlaves.validar(Algoritmo.AES, texto), "Llave AES invalida");
            rechazar(() -> GestorLlaves.validar(Algoritmo.DES, texto), "Llave DES invalida");
        }
        for (String hexadecimal : new String[] {"0101010101010101", "0000000000000000"}) {
            String debil = java.util.Base64.getEncoder().encodeToString(HexFormat.of().parseHex(hexadecimal));
            rechazar(() -> GestorLlaves.validar(Algoritmo.DES, debil), "Llave DES debil o paridad incorrecta");
        }
        String otroRSA = GestorLlaves.generar(Algoritmo.RSA);
        String incompatibles = llaves.get(Algoritmo.RSA).split(":")[0] + ":" + otroRSA.split(":")[1];
        rechazar(() -> GestorLlaves.validar(Algoritmo.RSA, incompatibles), "Par RSA incorrecto");
        rechazar(() -> GestorLlaves.validar(Algoritmo.RSA, "publica:privada"), "RSA no codificado");
        int[][] matriz = {{3, 2}, {5, 3}};
        Hill hill = new Hill(matriz);
        matriz[0][0] = 0;
        iguales(new byte[] {7, 11}, hill.cifrarBloque(new byte[] {1, 2}), "Copia defensiva Hill");
        for (int tamano : new int[] {24, 32}) {
            String texto = java.util.Base64.getEncoder().encodeToString(new byte[tamano]);
            GestorLlaves.validar(Algoritmo.AES, texto);
            comprobaciones++;
        }
    }

    private static void probarIVIndicado(Map<Algoritmo, String> llaves) throws Exception {
        MotorCriptografico motor = new MotorCriptografico();
        ProcesadorImagen imagen = new ProcesadorImagen("prueba.png", crearImagen("png"));
        for (Algoritmo algoritmo : Algoritmo.values()) {
            String llave = llaves.get(algoritmo);
            String ivHexadecimal = "a1".repeat(algoritmo.obtenerTamanoBloque());
            for (TipoModo modo : new TipoModo[] {TipoModo.CBC, TipoModo.CFB}) {
                ResultadoCifrado primero = motor.cifrar(imagen, algoritmo, modo, llave, ivHexadecimal);
                // Se admiten mayusculas y espacios alrededor.
                ResultadoCifrado segundo = motor.cifrar(imagen, algoritmo, modo, llave,
                        " " + ivHexadecimal.toUpperCase() + " ");
                iguales(HexFormat.of().parseHex(ivHexadecimal), primero.iv(), "IV indicado " + algoritmo + "/" + modo);
                iguales(imagen.obtenerBytesRGB(), motor.descifrar(primero, llave), "Descifrado con IV indicado");
                if (algoritmo == Algoritmo.RSA) {
                    // Mismo IV, pero cada cifrado usa una llave AES de sesion nueva.
                    comprobar(!Arrays.equals(primero.datos(), segundo.datos()), "RSA: llave de sesion nueva");
                } else {
                    iguales(primero.datos(), segundo.datos(), "Mismo IV y llave: mismo cifrado " + algoritmo + "/" + modo);
                }
                rechazar(() -> motor.cifrar(imagen, algoritmo, modo, llave, "a1"), "IV corto");
                rechazar(() -> motor.cifrar(imagen, algoritmo, modo, llave,
                        "zz".repeat(algoritmo.obtenerTamanoBloque())), "IV no hexadecimal");
            }
            rechazar(() -> motor.cifrar(imagen, algoritmo, TipoModo.ECB, llave, ivHexadecimal), "IV indicado en ECB");
        }
    }

    private static void probarImagenes(Path carpeta, Map<Algoritmo, String> llaves) throws Exception {
        MotorCriptografico motor = new MotorCriptografico();
        for (String extension : new String[] {"bmp", "png", "jpg", "jpeg"}) {
            byte[] bytes = crearImagen(extension);
            Path rutaOriginal = carpeta.resolve("original." + extension);
            Files.write(rutaOriginal, bytes);
            ProcesadorImagen imagen = ProcesadorImagen.cargar(rutaOriginal);
            comprobar(imagen.obtenerAncho() == 7 && imagen.obtenerAlto() == 5
                    && imagen.obtenerTamanoBytes() == bytes.length, "Dimensiones y tamano");
            byte[] rgb = imagen.obtenerBytesRGB();
            comprobar(rgb.length == 7 * 5 * 3, "Longitud RGB");
            for (int y = 0; y < 5; y++) {
                for (int x = 0; x < 7; x++) {
                    int[] componentes = imagen.obtenerRGB(x, y);
                    for (int componente = 0; componente < 3; componente++) {
                        comprobar(Byte.toUnsignedInt(rgb[(y * 7 + x) * 3 + componente]) == componentes[componente],
                                "Componentes RGB por pixel");
                    }
                }
            }
            for (Algoritmo algoritmo : Algoritmo.values()) {
                String llave = llaves.get(algoritmo);
                for (TipoModo modo : TipoModo.values()) {
                    ResultadoCifrado resultado = motor.cifrar(imagen, algoritmo, modo, llave);
                    Path rutaCifrada = carpeta.resolve(algoritmo + "-" + modo + "-" + extension + ".cripto");
                    ArchivoCifrado.exportar(rutaCifrada, resultado);
                    ResultadoCifrado importado = ArchivoCifrado.importar(rutaCifrada);
                    byte[] recuperados = motor.descifrar(importado, llave);
                    iguales(rgb, recuperados, "Recuperacion RGB " + algoritmo + "/" + modo + "/" + extension);
                    iguales(ResumenSHA256.calcular(rgb), importado.resumenOriginal(), "SHA-256 RGB original");
                    iguales(importado.resumenOriginal(), ResumenSHA256.calcular(recuperados), "SHA-256 RGB recuperado");
                    iguales(resultado.datos(), importado.datos(), "Exportacion completa, incluido el padding");
                    iguales(imagen.obtenerAlpha(), importado.alpha(), "Alpha exportado sin cifrar");
                    int bloque = switch (algoritmo) {
                        case HILL -> 2;
                        case DES -> 8;
                        case AES, RSA -> 16;
                    };
                    comprobar(resultado.tamanoOriginal() == rgb.length && resultado.datos().length
                            == (modo == TipoModo.CFB ? rgb.length : (rgb.length / bloque + 1) * bloque),
                            "Longitud RGB y padding");
                    Path rutaRecuperada = carpeta.resolve("recuperada.png");
                    comprobar(ImageIO.write(ProcesadorImagen.construirImagen(recuperados,
                            importado.ancho(), importado.alto(), importado.alpha()), "png", rutaRecuperada.toFile()),
                            "Guardado PNG");
                    ProcesadorImagen recuperada = ProcesadorImagen.cargar(rutaRecuperada);
                    iguales(rgb, recuperada.obtenerBytesRGB(), "RGB del PNG guardado");
                    iguales(imagen.obtenerAlpha(), recuperada.obtenerAlpha(), "Alpha del PNG guardado");
                    comprobar(recuperada.obtenerAncho() == 7 && recuperada.obtenerAlto() == 5,
                            "Dimensiones recuperadas");
                    byte[] copia = resultado.datos();
                    copia[0] ^= 1;
                    comprobar(copia[0] != resultado.datos()[0], "Contenedor inmutable");
                    BufferedImage vista = ProcesadorImagen.construirImagen(resultado.datos(),
                            resultado.ancho(), resultado.alto(), resultado.alpha());
                    byte[] cifrados = resultado.datos();
                    for (int y = 0; y < 5; y++) {
                        for (int x = 0; x < 7; x++) {
                            int posicion = (y * 7 + x) * 3;
                            int pixelCifrado = vista.getRGB(x, y);
                            comprobar(((pixelCifrado >>> 16) & 255) == Byte.toUnsignedInt(cifrados[posicion])
                                    && ((pixelCifrado >>> 8) & 255) == Byte.toUnsignedInt(cifrados[posicion + 1])
                                    && (pixelCifrado & 255) == Byte.toUnsignedInt(cifrados[posicion + 2]),
                                    "Vista sin repeticion de bytes");
                            comprobar((pixelCifrado >>> 24) == (imagen.obtenerImagen().getRGB(x, y) >>> 24),
                                    "Alpha de la vista cifrada");
                        }
                    }
                }
            }
        }
    }

    private static void probarArchivosInvalidos(Path carpeta, Map<Algoritmo, String> llaves) throws Exception {
        MotorCriptografico motor = new MotorCriptografico();
        ProcesadorImagen imagen = new ProcesadorImagen("prueba.png", crearImagen("png"));
        for (Algoritmo algoritmo : Algoritmo.values()) {
            String otraLlave = GestorLlaves.generar(algoritmo);
            for (TipoModo modo : TipoModo.values()) {
                ResultadoCifrado resultado = motor.cifrar(imagen, algoritmo, modo, llaves.get(algoritmo));
                rechazar(() -> motor.descifrar(resultado, otraLlave), "Llave incorrecta " + algoritmo + "/" + modo);
                Path ruta = carpeta.resolve("alterado.cripto");
                ArchivoCifrado.exportar(ruta, resultado);
                byte[] contenedor = Files.readAllBytes(ruta);
                contenedor[contenedor.length - 1] ^= 1;
                Files.write(ruta, contenedor);
                ResultadoCifrado alterado = ArchivoCifrado.importar(ruta);
                rechazar(() -> motor.descifrar(alterado, llaves.get(algoritmo)), "Cifrado alterado");
            }
        }
        ResultadoCifrado resultado = motor.cifrar(imagen, Algoritmo.AES, TipoModo.CBC, llaves.get(Algoritmo.AES));
        Path ruta = carpeta.resolve("invalido.cripto");
        ArchivoCifrado.exportar(ruta, resultado);
        byte[] valido = Files.readAllBytes(ruta);
        for (int longitud : new int[] {0, 3, 20, valido.length - 1}) {
            Files.write(ruta, Arrays.copyOf(valido, longitud));
            rechazar(() -> ArchivoCifrado.importar(ruta), "Archivo truncado");
        }
        byte[] extendido = Arrays.copyOf(valido, valido.length + 1);
        Files.write(ruta, extendido);
        rechazar(() -> ArchivoCifrado.importar(ruta), "Bytes adicionales");
        byte[] marcaIncorrecta = valido.clone();
        marcaIncorrecta[0] ^= 1;
        Files.write(ruta, marcaIncorrecta);
        rechazar(() -> ArchivoCifrado.importar(ruta), "Marca incorrecta");
        byte[] versionIncorrecta = valido.clone();
        versionIncorrecta[7] = 1;
        Files.write(ruta, versionIncorrecta);
        rechazar(() -> ArchivoCifrado.importar(ruta), "Version desconocida");
        rechazar(() -> new ProcesadorImagen("invalida.png", new byte[] {1, 2, 3}), "Archivo no imagen");
        rechazar(() -> new ProcesadorImagen("imagen.gif", crearImagen("png")), "Extension no admitida");
        ResultadoCifrado otro = motor.cifrar(imagen, Algoritmo.AES, TipoModo.CBC, llaves.get(Algoritmo.AES));
        comprobar(!Arrays.equals(resultado.iv(), otro.iv()), "IV fresco por cifrado");
    }

    private static byte[] crearImagen(String extension) throws IOException {
        BufferedImage imagen = new BufferedImage(7, 5,
                extension.equals("png") ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 7; x++) {
                imagen.setRGB(x, y, ((x == 0 ? 0 : 80 + x * 20) << 24)
                        | ((x * 37) << 16) | ((y * 51) << 8) | (x + y));
            }
        }
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        if (!ImageIO.write(imagen, extension, salida)) {
            throw new IOException("No hay escritor para " + extension);
        }
        // Estos bytes del archivo no forman parte de los componentes que se cifran.
        salida.write(new byte[] {0, 1, 2, 3, (byte) 128, (byte) 255, 10, 20, 30, 40, 50, 60, 70});
        return salida.toByteArray();
    }

    private static void iguales(byte[] esperado, byte[] actual, String mensaje) {
        comprobar(Arrays.equals(esperado, actual), mensaje);
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        comprobaciones++;
    }

    private static void rechazar(Accion accion, String mensaje) throws Exception {
        try {
            accion.ejecutar();
        } catch (IllegalArgumentException | IOException excepcionEsperada) {
            comprobaciones++;
            return;
        }
        throw new AssertionError("Se acepto: " + mensaje);
    }

    @FunctionalInterface
    private interface Accion {
        void ejecutar() throws Exception;
    }
}
