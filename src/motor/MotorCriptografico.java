package motor;

import cifradores.AES;
import cifradores.CifradorBloque;
import cifradores.RSA;
import imagenes.ProcesadorImagen;
import imagenes.ResultadoCifrado;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import llaves.GestorLlaves;
import modos.TipoModo;
import utilidades.GeneradorIV;
import utilidades.ResumenSHA256;

/** Servicio independiente de Swing: cifra solo RGB y verifica los componentes recuperados. */
public final class MotorCriptografico {
    public ResultadoCifrado cifrar(ProcesadorImagen imagen, Algoritmo algoritmo, TipoModo modo, String llave) {
        return cifrar(imagen, algoritmo, modo, llave, "");
    }

    /**
     * El IV se indica en hexadecimal; si esta vacio se genera uno aleatorio. Fijarlo a mano solo tiene
     * fines didacticos: repetir un IV con la misma llave vuelve deterministas a CBC y CFB.
     */
    public ResultadoCifrado cifrar(ProcesadorImagen imagen, Algoritmo algoritmo, TipoModo modo, String llave,
            String ivHexadecimal) {
        byte[] iv = prepararIV(algoritmo, modo, ivHexadecimal);
        CifradorBloque cifrador;
        byte[] protegida = new byte[0];
        if (algoritmo == Algoritmo.RSA) {
            KeyPair par = GestorLlaves.obtenerParRSA(llave);
            try {
                KeyGenerator generador = KeyGenerator.getInstance("AES");
                generador.init(128);
                SecretKey simetrica = generador.generateKey();
                protegida = RSA.protegerLlave(simetrica, par.getPublic());
                cifrador = new AES(simetrica);
            } catch (GeneralSecurityException excepcion) {
                throw new IllegalStateException("No se pudo generar la llave AES de sesion.", excepcion);
            }
        } else {
            cifrador = GestorLlaves.crearCifrador(algoritmo, llave);
        }
        byte[] originales = imagen.obtenerBytesRGB();
        // Los modos existentes agrupan los componentes segun el bloque y aplican el relleno necesario.
        byte[] cifrados = modo.crear().cifrar(originales, cifrador, iv);
        return new ResultadoCifrado(imagen.obtenerNombre(), algoritmo, modo, imagen.obtenerAncho(),
                imagen.obtenerAlto(), originales.length, imagen.obtenerAlpha(),
                ResumenSHA256.calcular(originales), iv, protegida, cifrados);
    }

    private static byte[] prepararIV(Algoritmo algoritmo, TipoModo modo, String ivHexadecimal) {
        boolean indicado = ivHexadecimal != null && !ivHexadecimal.isBlank();
        if (modo == TipoModo.ECB) {
            if (indicado) {
                throw new IllegalArgumentException("ECB no utiliza IV.");
            }
            return new byte[0];
        }
        int tamano = algoritmo.obtenerTamanoBloque();
        return indicado ? GeneradorIV.interpretar(ivHexadecimal, tamano) : GeneradorIV.generar(tamano);
    }

    /** Siempre se descifra con el IV guardado en el contenedor. */
    public byte[] descifrar(ResultadoCifrado resultado, String llave) {
        CifradorBloque cifrador;
        if (resultado.algoritmo() == Algoritmo.RSA) {
            KeyPair par = GestorLlaves.obtenerParRSA(llave);
            cifrador = new AES(RSA.recuperarLlave(resultado.llaveProtegida(), par.getPrivate()));
        } else {
            cifrador = GestorLlaves.crearCifrador(resultado.algoritmo(), llave);
        }
        byte[] recuperados = resultado.modo().crear().descifrar(resultado.datos(), cifrador, resultado.iv());
        if (recuperados.length != resultado.tamanoOriginal()
                || !MessageDigest.isEqual(ResumenSHA256.calcular(recuperados), resultado.resumenOriginal())) {
            throw new IllegalArgumentException("SHA-256 no coincide: llave incorrecta o datos alterados.");
        }
        return recuperados;
    }
}
