package cifradores;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.DESKeySpec;


public class DES implements CifradorBloque {
    private static final int TAMANO_BLOQUE = 8;
    
    // Guardamos dos instancias de Cipher ya inicializadas para no tener que crearlas en cada bloque
    private final Cipher cifrador;
    private final Cipher descifrador;

    // Constructor por defecto: crea una llave aleatoria si no nos pasan una
    public DES() {
        this(generarLlave());
    }

    public DES(SecretKey llave) {
        try {
            // Validamos que la llave sea de tipo DES, mida 8 bytes, cumpla con los bits de paridad
            // y no sea una de las llaves debiles conocidas (como puros ceros o unos)
            if (llave == null || !"DES".equalsIgnoreCase(llave.getAlgorithm())
                    || llave.getEncoded() == null || llave.getEncoded().length != 8
                    || !DESKeySpec.isParityAdjusted(llave.getEncoded(), 0)
                    || DESKeySpec.isWeak(llave.getEncoded(), 0)) {
                throw new IllegalArgumentException("La llave DES debe tener 8 bytes, paridad impar y no ser debil.");
            }
            
            // Usamos ECB y NoPadding porque esta clase solo cifra un bloque exacto a la vez.
            // el modo de operacion real (CBC, CTR, etc.) y el relleno se manejan afuera
            cifrador = Cipher.getInstance("DES/ECB/NoPadding");
            descifrador = Cipher.getInstance("DES/ECB/NoPadding");
            
            cifrador.init(Cipher.ENCRYPT_MODE, llave);
            descifrador.init(Cipher.DECRYPT_MODE, llave);
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("Llave DES no valida.", excepcion);
        }
    }

    // Genera una llave DES aleatoria de 56 bits usando KeyGenerator
    private static SecretKey generarLlave() {
        try {
            KeyGenerator generador = KeyGenerator.getInstance("DES");
            generador.init(56);
            return generador.generateKey();
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalStateException("No se pudo generar la llave DES.", excepcion);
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

    // Metodo comun para cifrar o descifrar un solo bloque de 8 bytes
    private byte[] procesarBloque(byte[] bloque, int modo) {
        if (bloque == null || bloque.length != TAMANO_BLOQUE) {
            throw new IllegalArgumentException("El bloque debe contener exactamente 8 bytes.");
        }

        try {
            // Usamos doFinal directamente porque el bloque ya tiene el tamano exacto
            return (modo == Cipher.ENCRYPT_MODE ? cifrador : descifrador).doFinal(bloque);
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalStateException("No se pudo procesar el bloque DES.", excepcion);
        }
    }
}