package modos;

import cifradores.CifradorBloque;
import java.util.Arrays;
import utilidades.OperacionesBytes;
import utilidades.Relleno;

/** CBC: cada bloque se mezcla con el cifrado anterior. En la primera iteración, se utiliza IV */
public class CBC implements ModoOperacion {
    @Override
    public byte[] cifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        int tamano = cifrador.obtenerTamanoBloque();
        ModoOperacion.validarIV(iv, tamano);
        // PKCS#7 (Padding) completa el ultimo bloque antes de cifrar.
        byte[] rellenados = Relleno.agregar(datos, tamano);
        byte[] resultado = new byte[rellenados.length];
        // El IV ocupa el lugar del bloque cifrado anterior en la primera iteracion.
        byte[] anterior = iv.clone();
        for (int posicion = 0; posicion < rellenados.length; posicion += tamano) {
            byte[] bloque = Arrays.copyOfRange(rellenados, posicion, posicion + tamano);
            // El cifrado obtenido se reutiliza como anterior en el siguiente bloque.
            anterior = cifrador.cifrarBloque(OperacionesBytes.xor(bloque, anterior));
            System.arraycopy(anterior, 0, resultado, posicion, tamano);
        }
        return resultado;
    }

    @Override
    public byte[] descifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        int tamano = cifrador.obtenerTamanoBloque();
        ModoOperacion.validarIV(iv, tamano);

        // Los datos deben ser divisibles entre el tamaño de bloque del descifrador a utilizar
        if (datos.length == 0 || datos.length % tamano != 0) {
            throw new IllegalArgumentException("Longitud de cifrado CBC no valida.");
        }
        byte[] resultado = new byte[datos.length];
        byte[] anterior = iv.clone();
        for (int posicion = 0; posicion < datos.length; posicion += tamano) {
            byte[] bloque = Arrays.copyOfRange(datos, posicion, posicion + tamano);
            byte[] salida = OperacionesBytes.xor(cifrador.descifrarBloque(bloque), anterior);
            System.arraycopy(salida, 0, resultado, posicion, tamano);
            anterior = bloque;
        }
        // Un relleno no valido suele indicar una llave incorrecta.
        return Relleno.quitar(resultado, tamano);
    }
}
