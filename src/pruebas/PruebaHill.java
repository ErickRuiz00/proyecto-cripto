package pruebas;

import cifradores.CifradorBloque;
import cifradores.Hill;
import java.util.Arrays;

/** Pruebas sencillas sin bibliotecas externas. */
public class PruebaHill {
    public static void main(String[] argumentos) {
        CifradorBloque cifrador = new Hill();
        byte[][] originales = {
            {0, 0},
            {1, 2},
            {10, 20},
            {(byte) 128, (byte) 255},
            {(byte) 255, 0},
            {(byte) 255, (byte) 255}
        };
        byte[][] esperados = {
            {0, 0},
            {7, 11},
            {70, 110},
            {126, 125},
            {(byte) 253, (byte) 251},
            {(byte) 251, (byte) 248}
        };

        if (cifrador.obtenerTamanoBloque() != 2) {
            throw new AssertionError("El tamano de bloque debe ser 2.");
        }

        System.out.println("Hill 2 x 2, modulo 256. Bytes mostrados sin signo.");
        System.out.println("Original -> Cifrado -> Recuperado");
        for (int indice = 0; indice < originales.length; indice++) {
            byte[] original = originales[indice];
            byte[] cifrado = cifrador.cifrarBloque(original);
            byte[] recuperado = cifrador.descifrarBloque(cifrado);

            System.out.println(mostrarBytes(original) + " -> "
                    + mostrarBytes(cifrado) + " -> " + mostrarBytes(recuperado));

            if (!Arrays.equals(cifrado, esperados[indice])) {
                throw new AssertionError("Cifrado incorrecto en la prueba " + indice);
            }
            if (!Arrays.equals(original, recuperado)) {
                throw new AssertionError("Descifrado incorrecto en la prueba " + indice);
            }
        }

        byte[][] bloquesInvalidos = {null, {}, {1}, {1, 2, 3}};
        for (byte[] bloque : bloquesInvalidos) {
            try {
                cifrador.cifrarBloque(bloque);
                throw new AssertionError("Se acepto un bloque invalido al cifrar.");
            } catch (IllegalArgumentException excepcionEsperada) {
                // El cifrador rechazo correctamente el bloque.
            }
            try {
                cifrador.descifrarBloque(bloque);
                throw new AssertionError("Se acepto un bloque invalido al descifrar.");
            } catch (IllegalArgumentException excepcionEsperada) {
                // El cifrador rechazo correctamente el bloque.
            }
        }

        System.out.println("Correcto: 6 pruebas de cifrado y descifrado.");
        System.out.println("Correcto: bloques invalidos rechazados al cifrar y descifrar.");
    }

    private static String mostrarBytes(byte[] bloque) {
        return "[" + (bloque[0] & 0xFF) + ", " + (bloque[1] & 0xFF) + "]";
    }
}
