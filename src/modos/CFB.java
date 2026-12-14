package modos;

import cifradores.CifradorBloque;
import java.util.Arrays;

/**
 * CFB con realimentacion de bloque completo (CFB128 en AES, CFB64 en DES, CFB16 en Hill).
 * En CFB-s se realimentan s bits del cifrado. Aqui s es igual al tamano del bloque, de modo que
 * el bloque cifrado completo es la siguiente entrada del cifrador y cada llamada produce un bloque
 * entero de flujo. Los datos nunca entran al cifrador, solo se combinan por XOR con el flujo
 */
public class CFB implements ModoOperacion {
    @Override
    public byte[] cifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        return procesar(datos, cifrador, iv, true);
    }

    @Override
    public byte[] descifrar(byte[] datos, CifradorBloque cifrador, byte[] iv) {
        return procesar(datos, cifrador, iv, false);
    }

    /**
     * Cifrar y descifrar son la misma operacion: generar el flujo con el bloque cifrado anterior y
     * aplicar XOR.
     */
    private byte[] procesar(byte[] datos, CifradorBloque cifrador, byte[] iv, boolean cifrar) {
        int tamano = cifrador.obtenerTamanoBloque();
        ModoOperacion.validarIV(iv, tamano);
        // La salida mide lo mismo que la entrada porque no hay relleno.
        byte[] resultado = new byte[datos.length];
        byte[] anterior = iv.clone();
        for (int posicion = 0; posicion < datos.length; posicion += tamano) {
            // CFB utiliza siempre la operación de cifrado, tambien al descifrar.
            byte[] flujo = cifrador.cifrarBloque(anterior);
            // El ultimo segmento puede ser parcial; solo se usan los bytes necesarios del flujo.
            int cantidad = Math.min(tamano, datos.length - posicion);
            for (int indice = 0; indice < cantidad; indice++) {
                resultado[posicion + indice] = (byte) (datos[posicion + indice] ^ flujo[indice]);
            }
            // Se realimenta con el bloque cifrado: la salida al cifrar y la entrada al descifrar.
            // Un segmento parcial solo puede ser el ultimo, asi que ya no hace falta realimentar.
            if (cantidad == tamano) {
                anterior = Arrays.copyOfRange(cifrar ? resultado : datos, posicion, posicion + tamano);
            }
        }
        return resultado;
    }
}
