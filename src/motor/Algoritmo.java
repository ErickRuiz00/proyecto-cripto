package motor;

public enum Algoritmo {
    HILL(2), DES(8), AES(16), RSA(16);

    private final int tamanoBloque;

    Algoritmo(int tamanoBloque) {
        this.tamanoBloque = tamanoBloque;
    }

    /** Tamano del bloque en bytes; RSA cifra la imagen con AES, por eso usa 16. */
    public int obtenerTamanoBloque() {
        return tamanoBloque;
    }
}
