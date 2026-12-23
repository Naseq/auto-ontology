<!--
SPDX-FileCopyrightText: Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES.
All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Deploying Auto-Ontology on Kubernetes

## Released artifacts

Releases are published to the public NGC Catalog under the `nvidia` org:

| Artifact | Location |
|---|---|
| Backend + ingestion image | `nvcr.io/nvidia/auto-ontology` |
| Frontend (Next.js) image | `nvcr.io/nvidia/auto-ontology-frontend` |
| MCP server image | `nvcr.io/nvidia/auto-ontology-mcp` |
| Helm chart | `auto-ontology` in the `https://helm.ngc.nvidia.com/nvidia` Helm repo (also listed in the NGC Catalog) |

Each release tags its images with the chart version, and the chart pins its
own images to that tag.

## Deploying a Release

To install the latest published release:

1. Add the NGC Helm repo:

   ```bash
   helm repo add nvidia https://helm.ngc.nvidia.com/nvidia
   helm repo update
   ```

   `helm search repo nvidia/auto-ontology --versions` lists the available
   releases.

2. Put the secrets in a values file. Create it in an editor rather than on
   the command line, so they stay out of shell history and process arguments,
   restrict it with `chmod 600`, and keep it out of git:

   ```yaml
   # auto-ontology-secrets.yaml
   defaultModelsApiKey: <API-KEY>
   postgresPassword: <POSTGRES-PASSWORD>
   adminEmail: <ADMIN-EMAIL>
   adminPassword: <ADMIN-PASSWORD>
   connectionStrings: <CONNECTION-STRINGS>   # optional; or add connections in the UI
   ```

3. Install the chart:

   ```bash
   helm install auto-ontology nvidia/auto-ontology -f auto-ontology-secrets.yaml
   ```

   This installs the latest release; add `--version <version>` to pin one.
   `helm list` shows which chart version was installed.

   `adminEmail` and `adminPassword` are required: self-service sign-up is
   disabled, so they create the first admin, and the install fails without
   them. If users will reach the app somewhere other than
   `http://localhost:3000` (the port-forward below), also set `appUrl` to that
   exact origin.

4. Expose the UI:

   ```bash
   kubectl port-forward svc/frontend 3000:3000
   ```

   The frontend (and pgAdmin) Services are `ClusterIP` by default. To expose
   the frontend on a node port instead, install with
   `--set frontend.service.type=NodePort` (port `frontend.service.nodePort`,
   default 30000) and set `appUrl` to that origin. Upgrading from a chart
   version that defaulted to NodePort? Set `frontend.service.type=NodePort`
   (and `pgadmin.service.type=NodePort`) to keep your existing access.

## Ingestion authentication and transport

All services must share `AUTH_SECRET` for gateway authentication. The backend
and ingestion service additionally share `INGESTION_SERVICE_AUTH_TOKEN`:
operational ingestion endpoints require `Authorization: Bearer <token>` as well
as the gateway credential. Missing or invalid server token configuration rejects
operational requests with HTTP 503; missing or wrong bearer credentials return
HTTP 401. `/health` and `/health/live` remain accessible without credentials.

With the bundled Secret enabled, Helm generates the ingestion token once on a
live install and preserves it on live upgrades. To set or rotate it, put
`ingestionServiceAuthToken: <random-token>` in your restricted secrets values
file and upgrade the release. Both backend and ingestion Deployments roll when
the bundled Secret changes; requests may fail authentication while a rotation
is in progress. For offline/GitOps rendering, set both `ingestionServiceAuthToken`
and `authSecret` explicitly so each render does not generate new credentials.
With `bundledSecret.enabled=false`, these values have no effect: your externally
managed `<release>-secrets` Secret must contain `INGESTION_SERVICE_AUTH_TOKEN`,
`INGESTION_SERVICE_URL`, and `AUTH_SECRET`. Restart backend and ingestion pods
together after rotating externally managed credentials.

**A private network alone provides no encryption.** Every credential-bearing
non-loopback hop must use HTTPS or an authenticated encrypted tunnel, such as
service-mesh mTLS. The chart and Compose defaults use
`http://ingestion-service:3002`; neither installs TLS nor an encrypted tunnel.
Protect that hop even on a private container or cluster network. With the
bundled Secret, set `ingestionServiceUrl: https://<ingestion-tls-endpoint>` to
point at an HTTPS endpoint you provision, or configure service-mesh mTLS for the
default in-cluster hop. For Compose, set `COMPOSE_INGESTION_SERVICE_URL` in `.env`
to your HTTPS endpoint, or configure an authenticated encrypted tunnel.

The proxy warns when sending bearer credentials to a non-loopback HTTP URL,
but cannot detect transparent tunnel protection. It deliberately does not
reject such URLs, preserving compatibility with deployments that encrypt the
hop outside the application. This is not a claim that the default hop is
encrypted.
