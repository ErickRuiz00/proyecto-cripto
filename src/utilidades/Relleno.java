package utilidades;

import java.util.Arrays;

/** Relleno PKCS#7 para ECB y CBC. CFB no requiere relleno. */
public final class Relleno {
    private Relleno() { }

    public static byte[] agregar(byte[] datos, int tamanoBloque) {
        if (tamanoBloque < 1 || tamanoBloque > 255) {
            throw new IllegalArgumentException("Tamano de bloque no valido para PKCS#7.");
        }
        int cantidad = tamanoBloque - datos.length % tamanoBloque;
        byte[] resultado = Arrays.copyOf(datos, Math.addExact(datos.length, cantidad));
        Arrays.fill(resultado, datos.length, resultado.length, (byte) cantidad);
        return resultado;
    }

    public static byte[] quitar(byte[] datos, int tamanoBloque) {
        if (tamanoBloque < 1 || tamanoBloque > 255 || datos.length == 0
                || datos.length % tamanoBloque != 0) {
            throw new IllegalArgumentException("Longitud no valida para PKCS#7.");
        }
        int cantidad = Byte.toUnsignedInt(datos[datos.length - 1]);
        if (cantidad < 1 || cantidad > tamanoBloque) {
            throw new IllegalArgumentException("Relleno no valido; revise la llave y los datos.");
        }
        for (int indice = datos.length - cantidad; indice < datos.length; indice++) {
            if (Byte.toUnsignedInt(datos[indice]) != cantidad) {
                throw new IllegalArgumentException("Relleno no valido; revise la llave y los datos.");
            }
        }
        return Arrays.copyOf(datos, datos.length - cantidad);
    }
}
