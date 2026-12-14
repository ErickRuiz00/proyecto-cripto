package archivos;

import imagenes.ResultadoCifrado;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import modos.TipoModo;
import motor.Algoritmo;

/** Contenedor binario versionado, sin serializacion Java ni llaves en claro. */
public final class ArchivoCifrado {
    private static final int MARCA = 0x43525054; // CRPT
    private static final int VERSION = 2;
    private static final int MAXIMO_ARCHIVO = 256 * 1024 * 1024;

    private ArchivoCifrado() { }

    public static void exportar(Path ruta, ResultadoCifrado resultado) throws IOException {
        byte[] datos = resultado.datos();
        byte[] alpha = resultado.alpha();
        if ((long) datos.length + alpha.length > MAXIMO_ARCHIVO - 131072) {
            throw new IOException("El borrador admite contenedores de hasta 256 MiB.");
        }
        try (DataOutputStream salida = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(ruta)))) {
            salida.writeInt(MARCA);
            salida.writeInt(VERSION);
            salida.writeUTF(resultado.nombreOriginal());
            salida.writeUTF(resultado.algoritmo().name());
            salida.writeUTF(resultado.modo().name());
            salida.writeInt(resultado.ancho());
            salida.writeInt(resultado.alto());
            salida.writeInt(resultado.tamanoOriginal());
            escribirBytes(salida, alpha);
            salida.write(resultado.resumenOriginal());
            escribirBytes(salida, resultado.iv());
            escribirBytes(salida, resultado.llaveProtegida());
            escribirBytes(salida, datos);
        }
    }

    public static ResultadoCifrado importar(Path ruta) throws IOException {
        long tamano = Files.size(ruta);
        if (tamano < 1 || tamano > MAXIMO_ARCHIVO) {
            throw new IOException("El contenedor debe medir entre 1 byte y 256 MiB.");
        }
        try (DataInputStream entrada = new DataInputStream(new BufferedInputStream(Files.newInputStream(ruta)))) {
            if (entrada.readInt() != MARCA || entrada.readInt() != VERSION) {
                throw new IOException("Formato o version de archivo cifrado no compatible.");
            }
            String nombre = entrada.readUTF();
            Algoritmo algoritmo = Algoritmo.valueOf(entrada.readUTF());
            TipoModo modo = TipoModo.valueOf(entrada.readUTF());
            int ancho = entrada.readInt();
            int alto = entrada.readInt();
            int longitud = entrada.readInt();
            byte[] alpha = leerBytes(entrada, (int) tamano);
            byte[] resumen = new byte[32];
            entrada.readFully(resumen);
            byte[] iv = leerBytes(entrada, 16);
            byte[] protegida = leerBytes(entrada, 16384);
            byte[] datos = leerBytes(entrada, (int) tamano);
            if (entrada.read() != -1) {
                throw new IOException("El archivo contiene datos adicionales inesperados.");
            }
            return new ResultadoCifrado(nombre, algoritmo, modo, ancho, alto, longitud,
                    alpha, resumen, iv, protegida, datos);
        } catch (IllegalArgumentException excepcion) {
            throw new IOException("Metadatos del archivo cifrado no validos.", excepcion);
        } catch (EOFException excepcion) {
            throw new IOException("El archivo cifrado esta truncado.", excepcion);
        }
    }

    private static void escribirBytes(DataOutputStream salida, byte[] datos) throws IOException {
        salida.writeInt(datos.length);
        salida.write(datos);
    }

    private static byte[] leerBytes(DataInputStream entrada, int maximo) throws IOException {
        int longitud = entrada.readInt();
        if (longitud < 0 || longitud > maximo) {
            throw new IOException("Longitud de campo no valida en el archivo cifrado.");
        }
        byte[] datos = entrada.readNBytes(longitud);
        if (datos.length != longitud) {
            throw new EOFException();
        }
        return datos;
    }
}
