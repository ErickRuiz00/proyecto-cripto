package cifradores;

/** Contrato comun para cifrar y descifrar un bloque de bytes. */
public interface CifradorBloque {
    byte[] cifrarBloque(byte[] bloque);

    byte[] descifrarBloque(byte[] bloque);

    /** Devuelve el tamano del bloque en bytes. */
    int obtenerTamanoBloque();
}
