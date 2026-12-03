# Artifact Server on Manchester

`deploy/orvex/production` is the production GitOps root. It emits 0 HTTPRoutes until the DNS cutover:
`routes.yaml` stays in the folder but is not listed in `production/kustomization.yaml`, because Platform
R12 denies a route while the hosted admin's hostnames allowlist is empty and the first production sync
would fail. The cutover PR re-adds `routes.yaml` together with the overlay hostnames and orvex-overlay #96,
and updates `check-render.py` to expect the routes. DNS remains on today's cluster until the move. There are
no ExternalDNS records in the production render.

`deploy/orvex/rehearsal` is a separate, empty environment with no hostnames or HTTPRoutes. Reach it
only with `kubectl -n artifact-server-rehearsal port-forward svc/artifact-server 8787:80` after the
rehearsal restore scrub and the required rehearsal guards are in place. Delete it at cutover.

Before stage 1, production uses today's Keycloak issuer and directory address. The application
network policy's two `/32:443` entries are pending Overlay 2's schema PR. They document the two
Cloudflare-fronted addresses already reachable under D107; they do not restrict egress or add
reachability. D107 allows every app namespace to reach the public internet (`0.0.0.0/0` and `::/0`,
except private, link-local, node, pod, service and LB-pool ranges) until the egress gateway.
