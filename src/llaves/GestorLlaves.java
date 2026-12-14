package llaves;

import cifradores.AES;
import cifradores.CifradorBloque;
import cifradores.DES;
import cifradores.Hill;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;
import javax.crypto.spec.SecretKeySpec;
import motor.Algoritmo;

public final class GestorLlaves {
    private static final SecureRandom ALEATORIO = new SecureRandom();

    private GestorLlaves() { }

    public static String generar(Algoritmo algoritmo) {
        try {
            if (algoritmo == Algoritmo.HILL) {
                while (true) {
                    int[][] matriz = {{ALEATORIO.nextInt(256), ALEATORIO.nextInt(256)},
                        {ALEATORIO.nextInt(256), ALEATORIO.nextInt(256)}};
                    int determinante = matriz[0][0] * matriz[1][1] - matriz[0][1] * matriz[1][0];
                    // En modulo 256 el determinante debe ser impar.
                    if (Math.floorMod(determinante, 2) == 1) {
                        return matriz[0][0] + " " + matriz[0][1] + "; "
                                + matriz[1][0] + " " + matriz[1][1];
                    }
                }
            }
            if (algoritmo == Algoritmo.RSA) {
                KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
                generador.initialize(2048, ALEATORIO);
                KeyPair par = generador.generateKeyPair();
                return Base64.getEncoder().encodeToString(par.getPublic().getEncoded()) + ":\n"
                        + Base64.getEncoder().encodeToString(par.getPrivate().getEncoded());
            }
            KeyGenerator generador = KeyGenerator.getInstance(algoritmo.name());
            generador.init(algoritmo == Algoritmo.AES ? 128 : 56, ALEATORIO);
            return Base64.getEncoder().encodeToString(generador.generateKey().getEncoded());
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalStateException("No se pudo generar la llave.", excepcion);
        }
    }

    public static void validar(Algoritmo algoritmo, String texto) {
        if (algoritmo == Algoritmo.RSA) {
            obtenerParRSA(texto);
        } else {
            crearCifrador(algoritmo, texto);
        }
    }

    public static CifradorBloque crearCifrador(Algoritmo algoritmo, String texto) {
        if (texto == null || texto.isBlank()) {
            throw new IllegalArgumentException("Ingrese o genere una llave.");
        }
        if (algoritmo == Algoritmo.HILL) {
            String[] valores = texto.trim().split("[\\s,;]+");
            if (valores.length != 4) {
                throw new IllegalArgumentException("Hill requiere cuatro enteros: a b; c d.");
            }
            try {
                return new Hill(new int[][] {{Integer.parseInt(valores[0]), Integer.parseInt(valores[1])},
                    {Integer.parseInt(valores[2]), Integer.parseInt(valores[3])}});
            } catch (NumberFormatException excepcion) {
                throw new IllegalArgumentException("La matriz Hill debe contener enteros de 0 a 255.", excepcion);
            }
        }
        try {
            byte[] bytes = Base64.getDecoder().decode(texto.replaceAll("\\s", ""));
            return switch (algoritmo) {
                case AES -> new AES(new SecretKeySpec(bytes, "AES"));
                case DES -> {
                    if (bytes.length != 8 || DESKeySpec.isWeak(bytes, 0)
                            || !DESKeySpec.isParityAdjusted(bytes, 0)) {
                        throw new IllegalArgumentException("DES requiere 8 bytes con paridad impar y llave no debil.");
                    }
                    SecretKey llave = SecretKeyFactory.getInstance("DES").generateSecret(new DESKeySpec(bytes));
                    yield new DES(llave);
                }
                case HILL, RSA -> throw new IllegalArgumentException("RSA utiliza un esquema hibrido con AES.");
            };
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("Llave simetrica no valida.", excepcion);
        }
    }

    public static KeyPair obtenerParRSA(String texto) {
        if (texto == null) {
            throw new IllegalArgumentException("Ingrese o genere las llaves RSA.");
        }
        String[] partes = texto.replaceAll("\\s", "").split(":", -1);
        if (partes.length != 2) {
            throw new IllegalArgumentException("RSA requiere publica X.509 y privada PKCS#8 en Base64, separadas por ':' .");
        }
        try {
            KeyFactory fabrica = KeyFactory.getInstance("RSA");
            RSAPublicKey publica = (RSAPublicKey) fabrica.generatePublic(
                    new X509EncodedKeySpec(Base64.getDecoder().decode(partes[0])));
            RSAPrivateKey privada = (RSAPrivateKey) fabrica.generatePrivate(
                    new PKCS8EncodedKeySpec(Base64.getDecoder().decode(partes[1])));
            if (publica.getModulus().bitLength() < 2048 || !publica.getModulus().equals(privada.getModulus())) {
                throw new IllegalArgumentException("RSA requiere un par correspondiente de al menos 2048 bits.");
            }
            Signature firma = Signature.getInstance("SHA256withRSA");
            byte[] mensaje = "Validacion de llaves".getBytes(StandardCharsets.UTF_8);
            firma.initSign(privada, ALEATORIO);
            firma.update(mensaje);
            byte[] prueba = firma.sign();
            firma.initVerify(publica);
            firma.update(mensaje);
            if (!firma.verify(prueba)) {
                throw new IllegalArgumentException("Las llaves RSA no corresponden al mismo par.");
            }
            return new KeyPair(publica, privada);
        } catch (GeneralSecurityException excepcion) {
            throw new IllegalArgumentException("Las llaves RSA no son validas.", excepcion);
        }
    }
}
