package cifradores;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/** RSA solo protege la llave AES; los modos manuales procesan la imagen con AES. */
public final class RSA {
    private static final OAEPParameterSpec PARAMETROS = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private RSA() { }

    public static byte[] protegerLlave(SecretKey llave, PublicKey publica) {
        try {
            Cipher cifrador = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cifrador.init(Cipher.ENCRYPT_MODE, publica, PARAMETROS);
            return cifrador.doFinal(llave.getEncoded());
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("No se pudo proteger la llave AES con RSA.", excepcion);
        }
    }

    public static SecretKey recuperarLlave(byte[] protegida, PrivateKey privada) {
        try {
            Cipher descifrador = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            descifrador.init(Cipher.DECRYPT_MODE, privada, PARAMETROS);
            byte[] bytes = descifrador.doFinal(protegida);
            if (bytes.length != 16) {
                throw new IllegalArgumentException("La llave hibrida recuperada no es AES de 128 bits.");
            }
            return new SecretKeySpec(bytes, "AES");
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("No se pudo recuperar la llave AES; revise la llave RSA.", excepcion);
        }
    }
}
