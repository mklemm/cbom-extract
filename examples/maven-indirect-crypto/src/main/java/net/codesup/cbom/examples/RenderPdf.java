package net.codesup.cbom.examples;

import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public final class RenderPdf {
    private RenderPdf() { }

    public static void main(String[] args) throws IOException {
        Path output = Path.of(args[0]);
        try (OutputStream stream = Files.newOutputStream(output)) {
            new PdfRendererBuilder()
                .withHtmlContent("<html><body><h1>Quarterly report</h1></body></html>", null)
                .toStream(stream)
                .run();
        }
    }
}
