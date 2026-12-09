# Local CBOMkit repository and frontend

This is a small, isolated development deployment of [CBOMkit 2.3.0](https://github.com/cbomkit/cbomkit/releases/tag/2.3.0), based on the [upstream Compose configuration](https://github.com/cbomkit/cbomkit/blob/2.3.0/docker-compose.yaml). It runs the full CBOMkit frontend, the Mnemosyne API, PostgreSQL 16 for persistence, and Open Policy Agent for local compliance checks.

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
| Open Policy Agent | Private internal network shared with the backend |

Use the literal `127.0.0.1` address for the browser to match the configured frontend origin. The stack has the Compose project name `cbom-extract-local`, so its containers, network and persistent volumes are separate from other Compose projects. The database and backend data live in Docker-managed named volumes, not in the Git worktree. Both published ports bind to IPv4 loopback; this development setup has no HTTP authentication or TLS and is not intended for remote or production use.

To select non-default ports, export `CBOMKIT_LOCAL_API_PORT` and/or `CBOMKIT_LOCAL_UI_PORT` before running Compose. These variables configure the frontend API/WebSocket origins and matching backend CORS origin together. Optionally set `CBOMKIT_LOCAL_DB_PASSWORD` to a custom development-only password before the first database initialization; it is not an API credential. A `local-cbomkit/.env` file is ignored by Git. Changing the database password after initialization requires a separate database password change.

## Compliance and viewer notices

The bundled CBOMkit 2.3.0 checker dereferences `cryptoProperties` on every component. A software-library component therefore triggers HTTP 500 and the frontend displays **Limited compliance results**. This deployment uses [CBOMkit’s Open Policy Agent integration](https://github.com/cbomkit/cbomkit/tree/2.3.0#external-compliance-evaluation) with a local policy that evaluates cryptographic assets. The policy retains CBOMkit’s basic post-quantum checks and reports unknown when the cryptographic metadata is insufficient. The results are a development assessment.

The policy receives the CBOM over an internal Docker network. Its port is available only to containers on that network. When activating this configuration on an existing installation, run `docker compose -f local-cbomkit/compose.yaml up -d`. Compose waits for the policy to answer before restarting the backend. The backend selects its evaluator at first use, so restart it after replacing a failed policy service. Test the policy from the project root:

```shell
docker compose -f local-cbomkit/compose.yaml run --rm --no-deps opa test /policies
```

**Some components are not shown** describes the asset table’s scope. The viewer omits software-library rows from that table. They are still present in the stored CBOM and identify the dependencies that own or use the cryptographic assets.

## Live integration tests

The project's [opt-in live suite](../README.md#cbomkit-live-verification) targets Cressida by default or the HTTPS VPS when selected. To check a running Compose instance, use its local health endpoint and the explicit upload command below.

## Upload your generated example CBOM

After building the [Maven example](../examples/maven-jca-bouncycastle/), use the existing, separate upload task from the project root:

```shell
CBOMKIT_BASE_URL=http://127.0.0.1:8081 \
CBOMKIT_AUTH_MODE=none \
CBOMKIT_CBOM_FILE=examples/maven-jca-bouncycastle/target/reports/cbom.json \
./gradlew :cbomkit-client:uploadCbom
```

This uploads the already generated document under its versioned PURL. Re-uploading the same identifier replaces that record on the repository. Review any artifact provenance and locations before sharing a CBOM with a different deployment.

CBOMkit 2.3.0 displays **Invalid CBOM** for a document without a top-level `serialNumber`. The exporter includes a fresh UUID per generation. To update an older example record, run the Maven example's `process-classes` phase with the current plugin and upload the new file under the same PURL.

The loopback-only backend accepts requests up to 32 MiB to accommodate the expanded Maven example's contextual finding and provenance data (the Quarkus default is 10 MiB). For a larger local inventory, set `CBOMKIT_LOCAL_MAX_BODY_SIZE` to a bounded size such as `64M` and recreate only the backend with `docker compose -f local-cbomkit/compose.yaml up -d --no-deps backend`. The database volume is retained. The Maven example also supports the separate `cbom:upload` goal directly.

## Stop and restart

```shell
docker compose -f local-cbomkit/compose.yaml logs --tail=100 backend
docker compose -f local-cbomkit/compose.yaml stop
docker compose -f local-cbomkit/compose.yaml up -d
```

Stopping and restarting the instance retains previously uploaded CBOMs. Do not remove its volumes if you want to keep those records.
