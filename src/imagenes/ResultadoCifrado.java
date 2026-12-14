package imagenes;

import modos.TipoModo;
import motor.Algoritmo;

/** Metadatos y contenido exportable. No contiene la llave del usuario. */
public record ResultadoCifrado(String nombreOriginal, Algoritmo algoritmo, TipoModo modo,
        int ancho, int alto, int tamanoOriginal, byte[] alpha, byte[] resumenOriginal, byte[] iv,
        byte[] llaveProtegida, byte[] datos) {
    public ResultadoCifrado {
        if (nombreOriginal == null || nombreOriginal.isBlank() || nombreOriginal.contains("/")
                || nombreOriginal.contains("\\") || algoritmo == null || modo == null
                || ancho <= 0 || alto <= 0 || tamanoOriginal <= 0
                || alpha == null || resumenOriginal == null || resumenOriginal.length != 32
                || iv == null || llaveProtegida == null || datos == null) {
            throw new IllegalArgumentException("Metadatos de cifrado no validos.");
        }
        long pixeles = (long) ancho * alto;
        if (pixeles > Integer.MAX_VALUE / 3 || tamanoOriginal != pixeles * 3
                || (alpha.length != 0 && alpha.length != pixeles)) {
            throw new IllegalArgumentException("Las dimensiones no coinciden con los componentes RGB o Alpha.");
        }
        int bloque = switch (algoritmo) {
            case HILL -> 2;
            case DES -> 8;
            case AES, RSA -> 16;
        };
        long longitudEsperada = modo == TipoModo.CFB ? tamanoOriginal
                : ((long) tamanoOriginal / bloque + 1) * bloque;
        if (iv.length != (modo == TipoModo.ECB ? 0 : bloque) || datos.length != longitudEsperada
                || (algoritmo == Algoritmo.RSA ? llaveProtegida.length < 256 : llaveProtegida.length != 0)) {
            throw new IllegalArgumentException("Longitudes de cifrado no validas.");
        }
        alpha = alpha.clone();
        resumenOriginal = resumenOriginal.clone();
        iv = iv.clone();
        llaveProtegida = llaveProtegida.clone();
        datos = datos.clone();
    }

    @Override public byte[] alpha() { return alpha.clone(); }
    @Override public byte[] resumenOriginal() { return resumenOriginal.clone(); }
    @Override public byte[] iv() { return iv.clone(); }
    @Override public byte[] llaveProtegida() { return llaveProtegida.clone(); }
    @Override public byte[] datos() { return datos.clone(); }
}
