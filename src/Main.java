import interfaz.VentanaPrincipal;
import javax.swing.SwingUtilities;

public class Main {
    public static void main(String[] argumentos) {
        SwingUtilities.invokeLater(() -> new VentanaPrincipal().setVisible(true));
    }
}
