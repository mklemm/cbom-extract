# Maven CBOM example with indirect cryptography

`RenderPdf` passes a short HTML document to OpenHTMLtoPDF and saves the result. Maven resolves `maven-indirect-crypto → openhtmltopdf-pdfbox → pdfbox`. The application uses only the renderer and file I/O. While saving an ordinary PDF, Apache PDFBox creates the document ID with JCA `MessageDigest` and SHA-256. [OpenHTMLtoPDF dependency declaration](https://central.sonatype.com/artifact/io.github.openhtmltopdf/openhtmltopdf-pdfbox/1.2.4) · [PDFBox writer source](https://github.com/apache/pdfbox/blob/3.0.8/pdfbox/src/main/java/org/apache/pdfbox/pdfwriter/COSWriter.java)

## Generate the CBOM

Run with Maven 3.9.9 or later and JDK 25 or later. From the repository root, generate the inventory.

```shell
mvn -f examples/maven-indirect-crypto/pom.xml process-classes
```

To test a local plugin build, run `./gradlew publishAllPublicationsToLocalBuildRepository` first. The example POM looks for the plugin in `build/repository` and accepts `-Dcbom.plugin.version=...` to select the version published there.

The report is `examples/maven-indirect-crypto/target/reports/cbom.json`. Look for the `SHA-256` asset and the finding for `COSWriter.write` calling `java.security.MessageDigest.getInstance`. The occurrence points to `pkg:maven/org.apache.pdfbox/pdfbox@3.0.8`. The classpath scan discovers the call in the dependency bytecode. The POM starts bounded contextual analysis inside `COSWriter.write` to resolve the algorithm and link it to the digest operation. This finding describes the writer itself. The separate rendering command exercises it.

## Render the PDF

```shell
mvn -f examples/maven-indirect-crypto/pom.xml process-classes exec:java
```

This writes `examples/maven-indirect-crypto/target/example.pdf`, with the generated document ID in its `/ID` entry. CBOM generation scans the compiled classpath and requires only `process-classes`.
