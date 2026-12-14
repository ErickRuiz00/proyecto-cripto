package modos;

import cifradores.CifradorBloque;

/** Contrato comun de los modos. Procesan datos de cualquier longitud usando un CifradorBloque. */
public interface ModoOperacion {
    byte[] cifrar(
        byte[] datos, // bytes RGB de entrada
        CifradorBloque cifrador, // Algoritmo a utilizar con su llave
        byte[] iv // Vector de inicializacion, vacio cuando utilizamos ECB
    );

    byte[] descifrar(
        byte[] datos,
        CifradorBloque cifrador,
        byte[] iv
    );

    /** El IV de CBC y CFB debe medir exactamente un bloque. */
    static void validarIV(byte[] iv, int tamanoBloque) {
        if (iv == null || iv.length != tamanoBloque) {
            throw new IllegalArgumentException("El IV debe tener " + tamanoBloque + " bytes.");
        }
    }
}
