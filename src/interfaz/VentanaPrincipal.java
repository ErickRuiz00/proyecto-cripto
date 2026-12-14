package interfaz;

import archivos.ArchivoCifrado;
import imagenes.ProcesadorImagen;
import imagenes.ResultadoCifrado;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.GridLayout;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import javax.imageio.ImageIO;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;
import llaves.GestorLlaves;
import modos.TipoModo;
import motor.Algoritmo;
import motor.MotorCriptografico;
import utilidades.GeneradorIV;
import utilidades.ResumenSHA256;

/** Interfaz provisional. Las operaciones criptograficas pertenecen al motor. */
@SuppressWarnings("serial")
public final class VentanaPrincipal extends JFrame {
    private final MotorCriptografico motor = new MotorCriptografico();
    private final JComboBox<Algoritmo> algoritmos = new JComboBox<>(Algoritmo.values());
    private final JComboBox<TipoModo> modos = new JComboBox<>(TipoModo.values());
    private final JTextArea llave = new JTextArea(3, 60);
    private final JTextArea informacion = new JTextArea(6, 80);
    private final JLabel ayudaLlave = new JLabel();
    private final JTextField iv = new JTextField(34);
    private final JLabel ayudaIV = new JLabel();
    private final JButton botonGenerarIV;
    private String origenIV = "";
    private final JLabel estado = new JLabel("Cargue una imagen o importe un archivo cifrado.");
    private final PanelImagen vistaOriginal = new PanelImagen("Original");
    private final PanelImagen vistaCifrada = new PanelImagen("RGB cifrado");
    private final PanelImagen vistaRecuperada = new PanelImagen("Recuperada");
    private final List<JButton> botones = new ArrayList<>();
    private ProcesadorImagen original;
    private ResultadoCifrado resultado;
    private byte[] recuperados;

    public VentanaPrincipal() {
        super("Proyecto Cripto - Borrador 2");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));
        JPanel configuracion = new JPanel();
        configuracion.setLayout(new javax.swing.BoxLayout(configuracion, javax.swing.BoxLayout.Y_AXIS));
        JPanel archivos = new JPanel(new FlowLayout(FlowLayout.LEFT));
        agregarBoton(archivos, "Cargar imagen", this::cargarImagen);
        agregarBoton(archivos, "Importar cifrado", this::importarCifrado);
        agregarBoton(archivos, "Exportar cifrado", this::exportarCifrado);
        agregarBoton(archivos, "Guardar recuperada", this::guardarRecuperada);
        configuracion.add(archivos);
        JPanel opciones = new JPanel(new FlowLayout(FlowLayout.LEFT));
        opciones.add(new JLabel("Algoritmo:"));
        opciones.add(algoritmos);
        opciones.add(new JLabel("Modo:"));
        opciones.add(modos);
        agregarBoton(opciones, "Generar llave", this::generarLlave);
        agregarBoton(opciones, "Validar llave", this::validarLlave);
        agregarBoton(opciones, "Cargar llave", this::cargarLlave);
        agregarBoton(opciones, "Guardar llave", this::guardarLlave);
        configuracion.add(opciones);
        llave.setLineWrap(true);
        JScrollPane entradaLlave = new JScrollPane(llave);
        entradaLlave.setBorder(BorderFactory.createTitledBorder("Llave (conserve una copia para descifrar despues)"));
        configuracion.add(entradaLlave);
        configuracion.add(ayudaLlave);
        JPanel panelIV = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panelIV.add(new JLabel("IV (hex):"));
        panelIV.add(iv);
        botonGenerarIV = agregarBoton(panelIV, "Generar IV", this::generarIV);
        panelIV.add(ayudaIV);
        configuracion.add(panelIV);
        JPanel operaciones = new JPanel(new FlowLayout(FlowLayout.LEFT));
        agregarBoton(operaciones, "Cifrar", this::cifrar);
        agregarBoton(operaciones, "Descifrar y verificar SHA-256", this::descifrar);
        configuracion.add(operaciones);
        add(configuracion, BorderLayout.NORTH);
        JPanel imagenes = new JPanel(new GridLayout(1, 3, 8, 0));
        imagenes.add(vistaOriginal);
        imagenes.add(vistaCifrada);
        imagenes.add(vistaRecuperada);
        add(imagenes, BorderLayout.CENTER);
        informacion.setEditable(false);
        informacion.setLineWrap(true);
        JPanel pie = new JPanel(new BorderLayout(4, 4));
        pie.add(new JScrollPane(informacion), BorderLayout.CENTER);
        pie.add(estado, BorderLayout.SOUTH);
        add(pie, BorderLayout.SOUTH);
        algoritmos.addActionListener(evento -> {
            actualizarAyuda();
            actualizarIV();
        });
        modos.addActionListener(evento -> actualizarIV());
        actualizarAyuda();
        actualizarIV();
        setMinimumSize(new Dimension(1040, 650));
        setSize(1200, 780);
        setLocationRelativeTo(null);
    }

    private JButton agregarBoton(JPanel panel, String texto, Runnable accion) {
        JButton boton = new JButton(texto);
        boton.addActionListener(evento -> {
            try {
                accion.run();
            } catch (RuntimeException excepcion) {
                mostrarError(excepcion);
            }
        });
        botones.add(boton);
        panel.add(boton);
        return boton;
    }

    private Algoritmo algoritmo() { return (Algoritmo) algoritmos.getSelectedItem(); }

    private void actualizarAyuda() {
        ayudaLlave.setText(switch (algoritmo()) {
            case HILL -> " Hill: cuatro enteros de 0 a 255, formato a b; c d. Determinante impar.";
            case DES -> " DES: 8 bytes en Base64, con paridad impar; no se admiten llaves debiles.";
            case AES -> " AES: 16, 24 o 32 bytes en Base64. Se generan llaves de 128 bits.";
            case RSA -> " RSA: publica X.509 : privada PKCS#8, ambas en Base64. La imagen se cifra con AES y el modo elegido.";
        });
    }

    private TipoModo modo() { return (TipoModo) modos.getSelectedItem(); }

    /** ECB desactiva el IV; si el IV escrito no mide un bloque del algoritmo elegido, se limpia. */
    private void actualizarIV() {
        int bytes = algoritmo().obtenerTamanoBloque();
        boolean usaIV = modo() != TipoModo.ECB;
        if (iv.getText().replaceAll("\\s", "").length() != bytes * 2) {
            iv.setText("");
        }
        iv.setEnabled(usaIV);
        botonGenerarIV.setEnabled(usaIV);
        ayudaIV.setText(usaIV
                ? " " + bytes + " bytes = " + bytes * 2 + " caracteres hex. Vacio: uno aleatorio en cada cifrado."
                : " ECB no utiliza IV.");
    }

    private void generarIV() {
        iv.setText(GeneradorIV.representar(GeneradorIV.generar(algoritmo().obtenerTamanoBloque())));
    }

    private void cargarImagen() {
        Path ruta = seleccionar(false, "Imagenes", new String[] {"bmp", "png", "jpg", "jpeg"}, null);
        if (ruta == null) { return; }
        ejecutar("Cargando imagen", () -> ProcesadorImagen.cargar(ruta), imagen -> {
            original = imagen;
            resultado = null;
            recuperados = null;
            vistaOriginal.mostrar(imagen.obtenerImagen());
            vistaCifrada.mostrar(null);
            vistaRecuperada.mostrar(null);
            actualizarInformacion();
        });
    }

    private void generarLlave() {
        Algoritmo seleccionado = algoritmo();
        ejecutar("Generando llave " + seleccionado, () -> GestorLlaves.generar(seleccionado), llave::setText);
    }

    private void validarLlave() {
        Algoritmo seleccionado = algoritmo();
        String texto = llave.getText();
        ejecutar("Validando llave " + seleccionado, () -> {
            GestorLlaves.validar(seleccionado, texto);
            return "Llave " + seleccionado + " valida.";
        }, mensaje -> JOptionPane.showMessageDialog(this, mensaje));
    }

    private void cargarLlave() {
        Path ruta = seleccionar(false, "Llaves", new String[] {"llave", "txt"}, null);
        if (ruta == null) { return; }
        Algoritmo seleccionado = algoritmo();
        ejecutar("Cargando llave", () -> {
            String texto = Files.readString(ruta, StandardCharsets.UTF_8);
            GestorLlaves.validar(seleccionado, texto);
            return texto;
        }, llave::setText);
    }

    private void guardarLlave() {
        String texto = llave.getText();
        Algoritmo seleccionado = algoritmo();
        Path ruta = seleccionar(true, "Llaves", new String[] {"llave"}, seleccionado + ".llave");
        if (ruta == null) { return; }
        ejecutar("Guardando llave", () -> {
            GestorLlaves.validar(seleccionado, texto);
            return Files.writeString(ruta, texto, StandardCharsets.UTF_8);
        }, ignorado -> { });
    }

    private void cifrar() {
        if (original == null) { throw new IllegalStateException("Cargue primero una imagen original."); }
        ProcesadorImagen imagen = original;
        Algoritmo seleccionado = algoritmo();
        TipoModo modo = modo();
        String texto = llave.getText();
        String textoIV = modo == TipoModo.ECB ? "" : iv.getText();
        ejecutar("Cifrando imagen", () -> prepararVista(motor.cifrar(imagen, seleccionado, modo, texto, textoIV)), vista -> {
            resultado = vista.resultado();
            origenIV = textoIV.isBlank() ? "generado aleatoriamente" : "indicado manualmente";
            recuperados = null;
            vistaCifrada.mostrar(vista.imagen());
            vistaRecuperada.mostrar(null);
            actualizarInformacion();
        });
    }

    private void descifrar() {
        if (resultado == null) { throw new IllegalStateException("Cifre una imagen o importe un contenedor."); }
        ResultadoCifrado cifrado = resultado;
        String texto = llave.getText();
        // Nunca permitir guardar una recuperacion anterior tras una verificacion fallida.
        recuperados = null;
        vistaRecuperada.mostrar(null);
        actualizarInformacion();
        ejecutar("Descifrando y verificando SHA-256", () -> {
            byte[] bytes = motor.descifrar(cifrado, texto);
            return new Recuperacion(bytes, ProcesadorImagen.construirImagen(bytes,
                    cifrado.ancho(), cifrado.alto(), cifrado.alpha()));
        }, recuperacion -> {
            recuperados = recuperacion.bytes();
            vistaRecuperada.mostrar(recuperacion.imagen());
            actualizarInformacion();
        });
    }

    private void exportarCifrado() {
        if (resultado == null) { throw new IllegalStateException("No hay datos cifrados para exportar."); }
        Path ruta = seleccionar(true, "Contenedor cifrado", new String[] {"cripto"}, resultado.nombreOriginal() + ".cripto");
        if (ruta == null) { return; }
        ResultadoCifrado cifrado = resultado;
        ejecutar("Exportando cifrado", () -> {
            ArchivoCifrado.exportar(ruta, cifrado);
            return ruta;
        }, ignorado -> { });
    }

    private void importarCifrado() {
        Path ruta = seleccionar(false, "Contenedor cifrado", new String[] {"cripto"}, null);
        if (ruta == null) { return; }
        ejecutar("Importando cifrado", () -> prepararVista(ArchivoCifrado.importar(ruta)), vista -> {
            resultado = vista.resultado();
            origenIV = "leido del contenedor";
            recuperados = null;
            if (original != null && (original.obtenerAncho() != resultado.ancho()
                    || original.obtenerAlto() != resultado.alto()
                    || !Arrays.equals(original.obtenerAlpha(), resultado.alpha())
                    || !MessageDigest.isEqual(ResumenSHA256.calcular(original.obtenerBytesRGB()),
                            resultado.resumenOriginal()))) {
                original = null;
            }
            vistaOriginal.mostrar(original == null ? null : original.obtenerImagen());
            vistaCifrada.mostrar(vista.imagen());
            vistaRecuperada.mostrar(null);
            algoritmos.setSelectedItem(resultado.algoritmo());
            modos.setSelectedItem(resultado.modo());
            actualizarInformacion();
        });
    }

    private void guardarRecuperada() {
        if (recuperados == null) { throw new IllegalStateException("Descifre y verifique la imagen primero."); }
        String nombre = resultado.nombreOriginal();
        int punto = nombre.lastIndexOf('.');
        nombre = (punto > 0 ? nombre.substring(0, punto) : nombre) + ".png";
        Path ruta = seleccionar(true, "Imagen recuperada PNG", new String[] {"png"}, nombre);
        if (ruta == null) { return; }
        byte[] bytes = recuperados;
        ResultadoCifrado cifrado = resultado;
        ejecutar("Guardando imagen recuperada PNG", () -> {
            BufferedImage imagen = ProcesadorImagen.construirImagen(bytes,
                    cifrado.ancho(), cifrado.alto(), cifrado.alpha());
            if (!ImageIO.write(imagen, "png", ruta.toFile())) {
                throw new java.io.IOException("No se pudo guardar la imagen en PNG.");
            }
            return ruta;
        }, ignorado -> { });
    }

    private VistaCifrada prepararVista(ResultadoCifrado cifrado) {
        BufferedImage imagen = ProcesadorImagen.construirImagen(cifrado.datos(),
                cifrado.ancho(), cifrado.alto(), cifrado.alpha());
        return new VistaCifrada(cifrado, imagen);
    }

    private void actualizarInformacion() {
        StringBuilder texto = new StringBuilder();
        if (original != null) {
            texto.append("Original: ").append(original.obtenerNombre()).append(" | ")
                    .append(original.obtenerAncho()).append(" x ").append(original.obtenerAlto())
                    .append(" | ").append(original.obtenerTamanoBytes()).append(" bytes\n")
                    .append("SHA-256 RGB original: ").append(ResumenSHA256.representar(
                            ResumenSHA256.calcular(original.obtenerBytesRGB()))).append('\n');
        }
        if (resultado != null) {
            texto.append("Contenedor: ").append(resultado.nombreOriginal()).append(" | ")
                    .append(resultado.ancho()).append(" x ").append(resultado.alto()).append(" | RGB: ")
                    .append(resultado.tamanoOriginal()).append(" bytes | cifrados: ")
                    .append(resultado.datos().length).append(" bytes | ").append(resultado.algoritmo())
                    .append(" / ").append(resultado.modo()).append('\n')
                    .append("IV: ").append(resultado.iv().length == 0 ? "no aplica (ECB)"
                            : GeneradorIV.representar(resultado.iv()) + " (" + origenIV + ")").append('\n')
                    .append("SHA-256 RGB esperado: ").append(ResumenSHA256.representar(resultado.resumenOriginal())).append('\n');
        }
        if (recuperados != null) {
            texto.append("SHA-256 RGB recuperado: ").append(ResumenSHA256.representar(
                    ResumenSHA256.calcular(recuperados))).append("\nVerificacion correcta: componentes RGB recuperados exactamente.");
        }
        informacion.setText(texto.toString());
        informacion.setCaretPosition(0);
    }

    private Path seleccionar(boolean guardar, String descripcion, String[] extensiones, String nombre) {
        JFileChooser selector = new JFileChooser();
        selector.setFileFilter(new FileNameExtensionFilter(descripcion, extensiones));
        if (nombre != null) { selector.setSelectedFile(new java.io.File(nombre)); }
        int eleccion = guardar ? selector.showSaveDialog(this) : selector.showOpenDialog(this);
        if (eleccion != JFileChooser.APPROVE_OPTION) { return null; }
        Path ruta = selector.getSelectedFile().toPath();
        if (guardar && extensiones.length == 1 && extensiones[0].equals("png")
                && !ruta.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".png")) {
            ruta = ruta.resolveSibling(ruta.getFileName() + ".png");
        }
        if (guardar && Files.exists(ruta) && JOptionPane.showConfirmDialog(this,
                "El archivo ya existe. ¿Desea reemplazarlo?", "Confirmar reemplazo",
                JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
            return null;
        }
        return ruta;
    }

    private <T> void ejecutar(String descripcion, Callable<T> tarea, Consumer<T> alTerminar) {
        ocupar(true);
        estado.setText(descripcion + "...");
        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception { return tarea.call(); }

            @Override protected void done() {
                try {
                    alTerminar.accept(get());
                    estado.setText(descripcion + ": completado.");
                } catch (InterruptedException excepcion) {
                    Thread.currentThread().interrupt();
                    mostrarError(excepcion);
                } catch (ExecutionException excepcion) {
                    mostrarError(excepcion.getCause());
                } catch (RuntimeException excepcion) {
                    mostrarError(excepcion);
                } finally {
                    ocupar(false);
                }
            }
        }.execute();
    }

    private void ocupar(boolean ocupado) {
        botones.forEach(boton -> boton.setEnabled(!ocupado));
        algoritmos.setEnabled(!ocupado);
        modos.setEnabled(!ocupado);
        llave.setEditable(!ocupado);
        iv.setEditable(!ocupado);
        if (!ocupado) {
            // Rehabilitar todos los botones no debe activar el IV en ECB.
            actualizarIV();
        }
    }

    private void mostrarError(Throwable excepcion) {
        String mensaje = excepcion.getMessage() == null ? excepcion.getClass().getSimpleName() : excepcion.getMessage();
        estado.setText("Error: " + mensaje);
        JOptionPane.showMessageDialog(this, mensaje, "No se pudo completar la operacion", JOptionPane.ERROR_MESSAGE);
    }

    private record VistaCifrada(ResultadoCifrado resultado, BufferedImage imagen) { }
    private record Recuperacion(byte[] bytes, BufferedImage imagen) { }

    private static class PanelImagen extends JPanel {
        private BufferedImage imagen;

        PanelImagen(String titulo) {
            setBorder(BorderFactory.createTitledBorder(titulo));
            setBackground(Color.WHITE);
        }

        void mostrar(BufferedImage imagen) {
            this.imagen = imagen;
            repaint();
        }

        @Override protected void paintComponent(Graphics grafico) {
            super.paintComponent(grafico);
            if (imagen == null) { return; }
            double escala = Math.min((getWidth() - 20.0) / imagen.getWidth(),
                    (getHeight() - 40.0) / imagen.getHeight());
            if (escala <= 0) { return; }
            int ancho = Math.max(1, (int) (imagen.getWidth() * escala));
            int alto = Math.max(1, (int) (imagen.getHeight() * escala));
            grafico.drawImage(imagen, (getWidth() - ancho) / 2, 25 + (getHeight() - 40 - alto) / 2,
                    ancho, alto, null);
        }
    }
}
