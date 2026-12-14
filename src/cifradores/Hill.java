package cifradores;

import java.math.BigInteger;


public class Hill implements CifradorBloque {
    // Se usa 256 porque cada byte va de 0 a 255
    private static final int MODULO = 256;
    private static final int TAMANO_BLOQUE = 2;

    private final int[][] llave;
    private final int[][] llaveInversa;

    // Constructor por defecto con una matriz 2x2 que ya sabemos que tiene inversa mod 256
    public Hill() {
        this(new int[][] {{3, 2}, {5, 3}});
    }

    public Hill(int[][] matriz) {
        // Validamos que nos pasen una matriz cuadrada de 2x2 y no venga nula
        if (matriz == null || matriz.length != 2 || matriz[0] == null
                || matriz[1] == null || matriz[0].length != 2 || matriz[1].length != 2) {
            throw new IllegalArgumentException("La llave Hill debe ser una matriz de 2 por 2.");
        }

        // Copiamos la matriz para evitar que la modifiquen desde afuera y validamos el rango
        llave = new int[2][2];
        for (int fila = 0; fila < 2; fila++) {
            for (int columna = 0; columna < 2; columna++) {
                int valor = matriz[fila][columna];
                if (valor < 0 || valor >= MODULO) {
                    throw new IllegalArgumentException("Los valores de Hill deben estar entre 0 y 255.");
                }
                llave[fila][columna] = valor;
            }
        }

        // Calculamos el determinante de la matriz 2x2: (a*d - b*c)
        int determinante = llave[0][0] * llave[1][1] - llave[0][1] * llave[1][0];
        
        // Buscamos el inverso multiplicativo del determinante mod 256 (si no tiene, lanza excepcion)
        int inversoDeterminante = calcularInversoModular(determinante);

        // Calculamos la matriz inversa para poder descifrar despues:
        // K^-1 = det(K)^-1 * adj(K) mod 256
        // Usamos floorMod para que los negativos se ajusten bien al rango [0, 255]
        llaveInversa = new int[][] {
            {
                Math.floorMod(inversoDeterminante * llave[1][1], MODULO),
                Math.floorMod(-inversoDeterminante * llave[0][1], MODULO)
            },
            {
                Math.floorMod(-inversoDeterminante * llave[1][0], MODULO),
                Math.floorMod(inversoDeterminante * llave[0][0], MODULO)
            }
        };
    }

    @Override
    public byte[] cifrarBloque(byte[] bloque) {
        // Multiplicamos el bloque por la matriz llave original
        return aplicarMatriz(bloque, llave);
    }

    @Override
    public byte[] descifrarBloque(byte[] bloque) {
        // Para descifrar es el mismo proceso pero usando la matriz inversa
        return aplicarMatriz(bloque, llaveInversa);
    }

    @Override
    public int obtenerTamanoBloque() {
        return TAMANO_BLOQUE;
    }

    // Metodo auxiliar para sacar el inverso modular
    private int calcularInversoModular(int numero) {
        int residuo = Math.floorMod(numero, MODULO);
        try {
            return BigInteger.valueOf(residuo).modInverse(BigInteger.valueOf(MODULO)).intValue();
        } catch (ArithmeticException excepcion) {
            // Si el determinante es par (no es coprimo con 256), no existe inverso
            throw new IllegalArgumentException("La matriz llave no es invertible modulo 256.", excepcion);
        }
    }

    // Realiza la multiplicacion de matriz (2x2) por vector columna (2x1) en modulo 256
    private byte[] aplicarMatriz(byte[] bloque, int[][] matriz) {
        if (bloque == null || bloque.length != TAMANO_BLOQUE) {
            throw new IllegalArgumentException(
                    "El bloque debe contener exactamente 2 bytes.");
        }

        // En Java los byte tienen signo (-128 a 127), con & 0xFF los pasamos a sin signo (0 a 255)
        int primero = bloque[0] & 0xFF;
        int segundo = bloque[1] & 0xFF;

        // Multiplicacion matricial normal y aplicamos modulo 256 antes de regresar a byte
        return new byte[] {
            (byte) ((matriz[0][0] * primero + matriz[0][1] * segundo) % MODULO),
            (byte) ((matriz[1][0] * primero + matriz[1][1] * segundo) % MODULO)
        };
    }
}
