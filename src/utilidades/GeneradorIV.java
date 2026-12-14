package utilidades;

import java.security.SecureRandom;
import java.util.HexFormat;

public final class GeneradorIV {
    private static final SecureRandom ALEATORIO = new SecureRandom();

    private GeneradorIV() { }

    public static byte[] generar(int tamanoBloque) {
        if (tamanoBloque <= 0) {
            throw new IllegalArgumentException("El tamano del IV debe ser positivo.");
        }
        byte[] iv = new byte[tamanoBloque];
        ALEATORIO.nextBytes(iv);
        return iv;
    }

    /** Interpreta un IV escrito en hexadecimal; debe medir exactamente un bloque. */
    public static byte[] interpretar(String texto, int tamanoBloque) {
        String limpio = texto == null ? "" : texto.replaceAll("\\s", "");
        byte[] iv;
        try {
            iv = HexFormat.of().parseHex(limpio);
        } catch (IllegalArgumentException excepcion) {
            throw new IllegalArgumentException("El IV debe escribirse en hexadecimal (0-9, a-f).", excepcion);
        }
        if (iv.length != tamanoBloque) {
            throw new IllegalArgumentException("El IV debe tener " + tamanoBloque + " bytes ("
                    + tamanoBloque * 2 + " caracteres hexadecimales).");
        }
        return iv;
    }

    public static String representar(byte[] iv) {
        return HexFormat.of().formatHex(iv);
    }
}
