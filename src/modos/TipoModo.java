package modos;

/** Modos disponibles; el nombre se guarda en el contenedor para descifrar con el mismo modo. */
public enum TipoModo {
    ECB, CBC, CFB;

    public ModoOperacion crear() {
        return switch (this) {
            case ECB -> new ECB();
            case CBC -> new CBC();
            case CFB -> new CFB();
        };
    }
}
