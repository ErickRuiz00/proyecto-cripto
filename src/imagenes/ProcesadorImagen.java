package imagenes;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import javax.imageio.ImageIO;

/** Carga la imagen y extrae sus componentes RGB y Alpha por filas. */
public final class ProcesadorImagen {
    private final String nombre;
    private final int tamanoBytes;
    private final BufferedImage imagen;

    public ProcesadorImagen(String nombre, byte[] bytes) throws IOException {
        String minusculas = nombre.toLowerCase(Locale.ROOT);
        if (!(minusculas.endsWith(".bmp") || minusculas.endsWith(".png")
                || minusculas.endsWith(".jpg") || minusculas.endsWith(".jpeg"))) {
            throw new IOException("Seleccione una imagen BMP, PNG, JPG o JPEG.");
        }
        this.imagen = interpretar(bytes);
        this.nombre = nombre;
        this.tamanoBytes = bytes.length;
    }

    public static ProcesadorImagen cargar(Path ruta) throws IOException {
        return new ProcesadorImagen(ruta.getFileName().toString(), Files.readAllBytes(ruta));
    }

    public static BufferedImage interpretar(byte[] bytes) throws IOException {
        BufferedImage imagen = ImageIO.read(new ByteArrayInputStream(bytes));
        if (imagen == null) {
            throw new IOException("El archivo no contiene una imagen compatible.");
        }
        return imagen;
    }

    public String obtenerNombre() { return nombre; }
    public int obtenerAncho() { return imagen.getWidth(); }
    public int obtenerAlto() { return imagen.getHeight(); }
    public int obtenerTamanoBytes() { return tamanoBytes; }
    public BufferedImage obtenerImagen() { return imagen; }

    public int[] obtenerRGB(int columna, int fila) {
        int pixel = imagen.getRGB(columna, fila);
        return new int[] {(pixel >>> 16) & 255, (pixel >>> 8) & 255, pixel & 255};
    }

    public byte[] obtenerBytesRGB() {
        byte[] resultado = new byte[Math.multiplyExact(Math.multiplyExact(obtenerAncho(), obtenerAlto()), 3)];
        int posicion = 0;
        for (int fila = 0; fila < obtenerAlto(); fila++) {
            for (int columna = 0; columna < obtenerAncho(); columna++) {
                int pixel = imagen.getRGB(columna, fila);
                resultado[posicion++] = (byte) (pixel >>> 16);
                resultado[posicion++] = (byte) (pixel >>> 8);
                resultado[posicion++] = (byte) pixel;
            }
        }
        return resultado;
    }

    /** Arreglo vacio si la imagen no tiene canal Alpha. */
    public byte[] obtenerAlpha() {
        if (!imagen.getColorModel().hasAlpha()) { return new byte[0]; }
        byte[] alpha = new byte[Math.multiplyExact(obtenerAncho(), obtenerAlto())];
        int posicion = 0;
        for (int fila = 0; fila < obtenerAlto(); fila++) {
            for (int columna = 0; columna < obtenerAncho(); columna++) {
                alpha[posicion++] = (byte) (imagen.getRGB(columna, fila) >>> 24);
            }
        }
        return alpha;
    }

    /** Construye los pixeles RGB; los bytes extra del padding permanecen en el contenedor. */
    public static BufferedImage construirImagen(byte[] datos, int ancho, int alto, byte[] alpha) {
        long pixeles = (long) ancho * alto;
        if (ancho <= 0 || alto <= 0 || pixeles > Integer.MAX_VALUE / 3 || datos == null
                || datos.length < pixeles * 3 || alpha == null
                || (alpha.length != 0 && alpha.length != pixeles)) {
            throw new IllegalArgumentException("Componentes o dimensiones de imagen no validos.");
        }
        BufferedImage vista = new BufferedImage(ancho, alto,
                alpha.length == 0 ? BufferedImage.TYPE_INT_RGB : BufferedImage.TYPE_INT_ARGB);
        int posicion = 0;
        for (int fila = 0; fila < alto; fila++) {
            for (int columna = 0; columna < ancho; columna++) {
                int opacidad = alpha.length == 0 ? 255 : Byte.toUnsignedInt(alpha[posicion / 3]);
                int rojo = Byte.toUnsignedInt(datos[posicion++]);
                int verde = Byte.toUnsignedInt(datos[posicion++]);
                int azul = Byte.toUnsignedInt(datos[posicion++]);
                vista.setRGB(columna, fila, (opacidad << 24) | (rojo << 16) | (verde << 8) | azul);
            }
        }
        return vista;
    }
}
