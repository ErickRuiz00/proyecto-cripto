package utilidades;

public final class OperacionesBytes {
    private OperacionesBytes() { }

    public static byte[] xor(byte[] primero, byte[] segundo) {
        if (primero.length != segundo.length) {
            throw new IllegalArgumentException("Los bloques XOR deben tener la misma longitud.");
        }
        byte[] resultado = new byte[primero.length];
        for (int indice = 0; indice < resultado.length; indice++) {
            resultado[indice] = (byte) (primero[indice] ^ segundo[indice]);
        }
        return resultado;
    }
}
