# CBOMKit on oumuamua

The VPS runs CBOMKit 2.4.0, PostgreSQL 16, and Open Policy Agent in the `cbomkit` Compose project. The [public hostname](https://cbomkit.codesup.net/) is served by Timebill's existing Caddy container. Caddy directs requests by hostname over the `cbomkit_proxy` Docker network and redirects HTTP to HTTPS. The Timebill Caddyfile retains its Let's Encrypt issuer and renewal settings. CBOMKit publishes no host ports.

## VPS layout

| Path | Purpose |
|---|---|
| `~/cbomkit-deploy/compose.yaml` | CBOMKit services |
| `~/cbomkit-deploy/caddy/` | Shared Caddyfile, CBOMKit site, and private `users` password hash file |
| `~/cbomkit-deploy/quantum_safe.rego` | The same PQC policy used on Cressida |
| `~/timebill-deploy/compose.override.yaml` | Mounts the shared Caddyfile and attaches Caddy to the CBOMKit network |
| `~/cbomkit-deploy/.env` | Private PostgreSQL password |
| `~/cbomkit-deploy/login` and `netrc` | Private CBOMKit HTTPS credentials for browser and command-line use |

Persistent Docker volumes are `cbomkit_database` for the PostgreSQL data and `cbomkit_backend-data` for backend working files. Caddy continues to use Timebill's existing certificate volumes. The CBOMKit login protects the frontend, repository API, and scan WebSocket. Retrieve it through your SSH session:

```sh
ssh oumuamua.klemm-scs.com 'cat ~/cbomkit-deploy/login'
```

## Apply updates and verify the site

Copy `compose.yaml`, `timebill-caddy.override.yaml`, and the two public Caddyfile templates from this directory. Copy `../opa/quantum_safe.rego` into `~/cbomkit-deploy/quantum_safe.rego`. Keep the `.env`, `login`, `netrc`, and `caddy/users` files private on the VPS. The initial setup creates the bridge with `docker network create cbomkit_proxy`.

The Caddy override is installed as `~/timebill-deploy/compose.override.yaml`. It imports Timebill's original Caddyfile and the CBOMKit site. From the corresponding directories on the VPS:

```sh
cd ~/cbomkit-deploy
docker compose config --quiet
docker compose up -d --wait

cd ~/timebill-deploy
docker compose run --rm --no-deps caddy caddy validate --config /etc/caddy/cbomkit/Caddyfile.shared --adapter caddyfile
docker compose exec -T caddy caddy reload --config /etc/caddy/cbomkit/Caddyfile.shared --adapter caddyfile
```

On initial installation, run `docker compose up -d --no-deps caddy` in the Timebill directory to apply the new mount and network. This recreates only the shared Caddy container. Use the same command whenever mounts or networks change.

```sh
curl -sSI http://cbomkit.codesup.net/
curl -fsS --netrc-file ~/cbomkit-deploy/netrc https://cbomkit.codesup.net/api
```

The first command returns a redirect to HTTPS. The authenticated API returns `{"status":"ok"}`. For the Maven examples, run `mvn -Pcbomkit-vps cbom:upload` from the example directory. For the [live integration tests](../../README.md#cbomkit-live-verification), set `CBOMKIT_TARGET=vps`. Both read `CBOMKIT_BASIC_USERNAME` and `CBOMKIT_BASIC_PASSWORD` from the process environment. Other build-plugin uploads can use `CBOMKIT_BASE_URL=https://cbomkit.codesup.net` and `CBOMKIT_AUTH_MODE=basic` with the same credential variables.

## Database copy from Cressida

The VPS database is a point-in-time PostgreSQL copy. For an initial copy, use `pg_dump --format=custom --no-owner --no-acl --serializable-deferrable` on Cressida and transfer the archive over SSH. Start only the VPS `db` service first. Verify the destination is empty and restore with `pg_restore --single-transaction --exit-on-error --no-owner --no-acl` before starting the API. Compare row counts, content fingerprints, and sequence values on both sides. A full restore includes the Flyway history and uses the VPS-specific database credentials. Copies after the initial setup require a separate migration plan for destination changes.
