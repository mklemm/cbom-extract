# CBOMkit on Cressida

The `cbomkit` namespace runs CBOMkit 2.4.0, PostgreSQL 16, and Open Policy Agent. The deployment uses the same [local policy](../opa/quantum_safe.rego) as the Compose instance, so mixed software and cryptographic components can be evaluated together.

| Endpoint | URL |
|---|---|
| CBOMkit frontend | <http://cbomkit.fornax.arpa/> |
| API health | <http://cbomkit.fornax.arpa/api> |
| Scanner WebSocket | `ws://cbomkit.fornax.arpa/v1/scan/{clientId}` |

Traefik uses its existing `web` entry point. The frontend and repository API share the HTTP origin, which is intended for the Fornax LAN. The route has no TLS or HTTP authentication. PostgreSQL and OPA have cluster-internal services.

## Deploy or apply updates

Run commands from the repository root with the Kubernetes context for Cressida selected:

```sh
kubectl get nodes cressida
kubectl apply -f local-cbomkit/kubernetes/namespace.yaml
# Run this only when provisioning a new database without the secret.
if [ -z "$(kubectl -n cbomkit get secret cbomkit-database --ignore-not-found -o name)" ]; then
  openssl rand -hex 32 | tr -d '\n' | kubectl -n cbomkit create secret generic cbomkit-database --from-file=password=/dev/stdin
fi
kubectl apply -k local-cbomkit
kubectl -n cbomkit rollout status deploy/postgres
kubectl -n cbomkit rollout status deploy/opa
kubectl -n cbomkit rollout status deploy/backend
kubectl -n cbomkit rollout status deploy/frontend
curl -fsS http://cbomkit.fornax.arpa/api
```

Keep the original database secret with the deployment when retaining the database. PostgreSQL reads it at first initialization. Apply OPA policy changes with `kubectl apply -k local-cbomkit` and wait for `deploy/opa` to roll out. If the backend selected the fallback evaluator during an OPA outage, restart `deploy/backend` once OPA is healthy.

## DNS

Install [dnsmasq.conf](dnsmasq.conf) at `/etc/dnsmasq.d/cbomkit.conf` on Cressida. It sets an explicit A and AAAA record for this hostname using the existing Traefik load balancer addresses. Validate and restart dnsmasq to load the configuration:

```sh
scp local-cbomkit/kubernetes/dnsmasq.conf cressida:cbomkit-dnsmasq.conf
ssh -t cressida 'sudo install -m 0644 "$HOME/cbomkit-dnsmasq.conf" /etc/dnsmasq.d/cbomkit.conf && sudo /usr/share/dnsmasq/systemd-helper checkconfig && sudo systemctl restart dnsmasq'
dig @192.168.178.149 cbomkit.fornax.arpa A +short
dig @192.168.178.149 cbomkit.fornax.arpa AAAA +short
```

## Persistence

| Cressida directory | Persistent volume | Contents |
|---|---|---|
| `/opt/cbomkit/postgres` | `cbomkit-postgres` | PostgreSQL data, including uploaded CBOMs |
| `/opt/cbomkit/backend` | `cbomkit-backend` | Backend working data |

Both volumes are pinned to Cressida and use the `Retain` reclaim policy. Kubernetes creates the directories during pod startup. The capacity values are for Kubernetes volume binding. The backing filesystem determines available space. Use PostgreSQL-aware backups for the CBOM repository and back up the backend directory separately if needed.

Run `./gradlew :cbomkit-client:liveIntegrationTest` to upload and retrieve two synthetic fixtures. For the generated Maven example, use `mvn -f examples/maven-jca-bouncycastle/pom.xml -Pcbomkit-cressida cbom:upload`. To upload a different generated CBOM with `./gradlew :cbomkit-client:uploadCbom`, set `CBOMKIT_BASE_URL=http://cbomkit.fornax.arpa`, `CBOMKIT_AUTH_MODE=none`, `CBOMKIT_ALLOW_INSECURE_HTTP=true`, and `CBOMKIT_CBOM_FILE` to the file path.
