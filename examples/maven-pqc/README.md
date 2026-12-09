# Maven CBOM example with ML-KEM-768

This standalone Maven project demonstrates post-quantum key encapsulation with ML-KEM-768 (FIPS 203) through the JDK's `javax.crypto.KEM` API. The application takes a recipient key from its caller. The test-source driver generates a disposable recipient key pair, runs encapsulation and decapsulation, and checks that both sides arrive at the same shared secret. The driver prints the result without exposing keys or secrets.

## Build and run

Use Maven 3.9.9 or later and JDK 25 or later. Run these commands from the repository root:

```sh
./gradlew publishAllPublicationsToLocalBuildRepository
mvn -f examples/maven-pqc/pom.xml test-compile exec:java
```

The `process-classes` phase generates `target/reports/cbom.json` in the example project. It scans the application classes before the round-trip driver is compiled. The generated CycloneDX 1.7 CBOM records the application's use of ML-KEM-768 with `primitive: kem`, including occurrences for encapsulation and decapsulation. The driver supplies keys for the demo from outside the application artifact.

## Upload to CBOMKit

For [CBOMKit on the VPS](https://cbomkit.codesup.net/), export `CBOMKIT_BASIC_USERNAME` and `CBOMKIT_BASIC_PASSWORD`, then run from the project checkout root:

```sh
mvn -f examples/maven-pqc/pom.xml -Pcbomkit-vps cbom:upload
```

For [Cressida](http://cbomkit.fornax.arpa/), select the LAN profile:

```sh
mvn -f examples/maven-pqc/pom.xml -Pcbomkit-cressida cbom:upload
```

The upload publishes the generated file under `pkg:maven/net.codesup.cbom.examples/maven-pqc-ml-kem@1.0.0-SNAPSHOT` by default. Select the `maven-pqc-ml-kem` report in the chosen server's inventory. Its compliance view should show **ML-KEM-768** and the overall report as **Quantum Safe** under the deployed policy. That result describes the cryptographic asset recorded in this example. The example demonstrates key encapsulation in isolation.
