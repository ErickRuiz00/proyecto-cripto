package utilidades;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class ResumenSHA256 {
    private ResumenSHA256() { }

    public static byte[] calcular(byte[] datos) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(datos);
        } catch (NoSuchAlgorithmException excepcion) {
            throw new IllegalStateException("SHA-256 no esta disponible.", excepcion);
        }
    }

    public static String representar(byte[] resumen) {
        return HexFormat.of().formatHex(resumen);
    }
}
