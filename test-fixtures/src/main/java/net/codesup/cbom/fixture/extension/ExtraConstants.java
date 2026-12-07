package net.codesup.cbom.fixture.extension;

/** A separate binary dependency whose fields require static initialization, not javac inlining. */
public final class ExtraConstants {
    public static final String NAMED_DIGEST = "SHA-".concat("384");
    public static final int NAMED_SIZE = Integer.parseInt("3072");

    private ExtraConstants() { }
}
