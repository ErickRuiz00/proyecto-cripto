package cifradores;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/**
 * Implementacion de AES usando javax.crypto.
 * Maneja bloques fijos de 16 bytes (128 bits) y llaves de 128, 192 o 256 bits.
 */
public class AES implements CifradorBloque {
    private static final int TAMANO_BLOQUE = 16;
    
    // Instancias separadas para encriptar y desencriptar mas rapido
    private final Cipher cifrador;
    private final Cipher descifrador;

    // Si no reciben llave, generamos una por defecto de 128 bits
    public AES() {
        this(generarLlave());
    }

    public AES(SecretKey llave) {
        // Verificamos que la llave sea AES y tenga longitud valida en bytes:
        // 16 bytes = 128 bits, 24 bytes = 192 bits, 32 bytes = 256 bits
        if (llave == null || !"AES".equalsIgnoreCase(llave.getAlgorithm())
                || llave.getEncoded() == null || (llave.getEncoded().length != 16
                && llave.getEncoded().length != 24 && llave.getEncoded().length != 32)) {
            throw new IllegalArgumentException("La llave AES debe tener 128, 192 o 256 bits.");
        }
        
        try {
            // Se configura sin padding y en ECB porque solo procesamos un bloque aislado
            cifrador = Cipher.getInstance("AES/ECB/NoPadding");
            descifrador = Cipher.getInstance("AES/ECB/NoPadding");
            
            cifrador.init(Cipher.ENCRYPT_MODE, llave);
            descifrador.init(Cipher.DECRYPT_MODE, llave);
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("Llave AES no valida.", excepcion);
        }
    }

    // Genera una llave AES aleatoria de 128 bits
    private static SecretKey generarLlave() {
        try {
            KeyGenerator generador = KeyGenerator.getInstance("AES");
            generador.init(128);
            return generador.generateKey();
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalStateException("No se pudo generar la llave AES.", excepcion);
        }
    }

    @Override
    public byte[] cifrarBloque(byte[] bloque) {
        return procesarBloque(bloque, Cipher.ENCRYPT_MODE);
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) {
        return procesarBloque(bloque, Cipher.DECRYPT_MODE);
    }

    @Override
    public int obtenerTamanoBloque() {
        return TAMANO_BLOQUE;
    }

    // Aplica la transformacion AES al bloque de 16 bytes segun el modo elegido
    private byte[] procesarBloque(byte[] bloque, int modo) {
        if (bloque == null || bloque.length != TAMANO_BLOQUE) {
            throw new IllegalArgumentException("El bloque debe contener exactamente 16 bytes.");
        }

        try {
            return (modo == Cipher.ENCRYPT_MODE ? cifrador : descifrador).doFinal(bloque);
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalStateException("No se pudo procesar el bloque AES.", excepcion);
        }
    }
}
