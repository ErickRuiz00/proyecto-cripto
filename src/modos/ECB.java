package modos;

import cifradores.CifradorBloque;
import java.util.Arrays;
import utilidades.Relleno;

/** ECB: cada bloque se cifra de forma independiente. No utiliza IV. */
public class ECB implements ModoOperacion {
    @Override
    public byte[] cifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        validarIVVacio(iv);
        // PKCS#7 completa el ultimo bloque antes de cifrar.
        return procesar(Relleno.agregar(datos, cifrador.obtenerTamanoBloque()), cifrador, true);
    }

    @Override
    public byte[] descifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        validarIVVacio(iv);
        int tamano = cifrador.obtenerTamanoBloque();
        if (datos.length == 0 || datos.length % tamano != 0) {
            throw new IllegalArgumentException("Longitud de cifrado ECB no valida.");
        }
        // Un relleno no valido suele indicar una llave incorrecta.
        return Relleno.quitar(procesar(datos, cifrador, false), tamano);
    }

    private void validarIVVacio(byte[] iv) {
        if (iv == null || iv.length != 0) {
            throw new IllegalArgumentException("ECB no utiliza IV: proporcione un arreglo vacio.");
        }
    }

    private byte[] procesar(byte[] datos, CifradorBloque cifrador, boolean cifrar) {
        // Hill usa bloques de 2 bytes, DES de 8 y AES de 16.
        int tamano = cifrador.obtenerTamanoBloque();
        byte[] resultado = new byte[datos.length];
        for (int posicion = 0; posicion < datos.length; posicion += tamano) {
            // Sin encadenamiento: bloques iguales producen cifrados iguales.
            byte[] bloque = Arrays.copyOfRange(datos, posicion, posicion + tamano);
            byte[] salida = cifrar ? cifrador.cifrarBloque(bloque) : cifrador.descifrarBloque(bloque);
            System.arraycopy(salida, 0, resultado, posicion, tamano);
        }
        return resultado;
    }
}
