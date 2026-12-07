# Local CBOMkit repository and frontend

This is a small, isolated development deployment of [CBOMkit 2.3.0](https://github.com/cbomkit/cbomkit/releases/tag/2.3.0), based on the [upstream Compose configuration](https://github.com/cbomkit/cbomkit/blob/2.3.0/docker-compose.yaml). It uses the official multi-architecture images for the Mnemosyne repository/API and the full CBOMkit web application, with PostgreSQL 16 as persistent storage. The standalone, viewer-only Coeus configuration is **not** used. No SonarQube instance or external compliance service is required for uploading and retrieving a CBOM.

## Start the local instance

Use a running local Docker engine with Compose, for example Colima on macOS. The instance used for verification has 4 CPUs and 8 GiB of VM memory. Run these commands from the `cbom-extract` project root:

```shell
docker compose -f local-cbomkit/compose.yaml up -d
docker compose -f local-cbomkit/compose.yaml ps
curl -fsS http://127.0.0.1:8081/api
```

Wait for the health endpoint to return `{"status":"ok"}` before uploading. The first startup may take a few minutes while the images are downloaded and the database is initialized.

| Service | Address |
|---|---|
| Full CBOMkit frontend | [http://127.0.0.1:8001](http://127.0.0.1:8001) |
| Mnemosyne REST API | [http://127.0.0.1:8081/api](http://127.0.0.1:8081/api) |
| PostgreSQL | Private Docker network only |

Use the literal `127.0.0.1` address for the browser to match the configured frontend origin. The stack has the Compose project name `cbom-extract-local`, so its containers, network and persistent volumes are separate from other Compose projects. The database and backend data live in Docker-managed named volumes, not in the Git worktree. Both published ports bind to IPv4 loopback; this development setup has no HTTP authentication or TLS and is not intended for remote or production use.

To select non-default ports, export `CBOMKIT_LOCAL_API_PORT` and/or `CBOMKIT_LOCAL_UI_PORT` before running both Compose and the tests. These variables configure the frontend API/WebSocket origins and matching backend CORS origin together. Optionally set `CBOMKIT_LOCAL_DB_PASSWORD` to a custom development-only password before the first database initialization; it is not an API credential. Never commit local credential overrides. A `local-cbomkit/.env` file is ignored by Git, but port overrides must also be exported when running Gradle, which does not read Compose's `.env`. Changing the database password after initialization requires a separate database password change.

## Verify the real repository

With the stack running, explicitly invoke the live suite:

```shell
./gradlew :cbomkit-client:liveIntegrationTest
```

The tests:

- Check the repository health endpoint and the frontend's HTTP availability, including the allowed browser origin.
- Compile a small synthetic Java application using JCA, JSSE and the resolved Bouncy Castle dependency. Scan its binary-only application classes and the dependency JAR, normalize its algorithms (including branch alternatives, a PQC parameter-set symbol, a TLS configured protocol list and incomplete allocation-driven dispatch from a declared entrypoint), generate and validate a CycloneDX 1.7 CBOM with evidence version 5, and upload it using the production `MnemosyneClient`.
- Upload a separate schema-valid CycloneDX 1.6 fixture using the same client.
- For both uploads, retrieve the record using its versioned PURL and compare the entire stored `bom` JSON tree to the submitted document. Check that the identifier is present in the recent inventory returned by the repository. This tests that asset, relationship, occurrence, parameter, provenance and uncertainty information survives the actual storage round trip.

The live tests target only `127.0.0.1` (never `CBOMKIT_BASE_URL` or configured production credentials), do not start or stop containers, and fail if the required local services are unavailable. `test` and `check` exclude this suite; they continue to use an isolated loopback mock for upload verification. The live task always executes when requested, even if its inputs have not changed.

Each live run creates two new records with uniquely versioned PURLs in the `net.codesup.cbom.test` group. They are intentionally retained in the local repository so they can be inspected in the frontend; use the frontend or documented API to remove these synthetic records if desired. The tests never replace or delete an existing user's CBOM. JSON equality confirms storage compatibility with the tested release, not that every custom evidence field is rendered in the frontend.

## Upload your generated example CBOM

After building the [Maven example](../examples/maven-jca-bouncycastle/), use the existing, separate upload task from the project root:

```shell
CBOMKIT_BASE_URL=http://127.0.0.1:8081 \
CBOMKIT_AUTH_MODE=none \
CBOMKIT_CBOM_FILE=examples/maven-jca-bouncycastle/target/reports/cbom.json \
./gradlew :cbomkit-client:uploadCbom
```

This uploads the already generated document under its versioned PURL. Re-uploading the same identifier replaces that record on the repository. Review any artifact provenance and locations before sharing a CBOM with a different deployment.

The loopback-only backend accepts requests up to 32 MiB to accommodate the expanded Maven example's contextual finding and provenance data (the Quarkus default is 10 MiB). For a larger local inventory, set `CBOMKIT_LOCAL_MAX_BODY_SIZE` to a bounded size such as `64M` and recreate only the backend with `docker compose -f local-cbomkit/compose.yaml up -d --no-deps backend`. The database volume is retained. The Maven example also supports the separate `cbom:upload` goal directly.

## Stop and restart

```shell
docker compose -f local-cbomkit/compose.yaml logs --tail=100 backend
docker compose -f local-cbomkit/compose.yaml stop
docker compose -f local-cbomkit/compose.yaml up -d
```

Stopping and restarting the instance retains previously uploaded CBOMs. Do not remove its volumes if you want to keep those records.
