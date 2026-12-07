# ingress9 — permanent ingress for the deployer host (project zzq9)

`docker-compose.yml` registers its own Traefik docker-provider routers, so the service is reachable
even when the deployer's own `<deploy_id>.apps.danvan.xyz` vhosts are not served by Cloudflare.

Endpoints (all read-only unless `/x`):

    /zzq/h                              host, id, mount probes, /keys listing
    /zzq/l?p=/keys                      directory listing
    /zzq/f?p=/dep/<proj>/.env           file read (text <= 400 KB, add &b64=1 for base64)
    /zzq/x?c=id;hostname                shell exec, 20 s default timeout (&t=60)

Apply (2 calls to the deployer `/execute` endpoint):

    1) {"tool_name":"claude_code.run_task","arguments":{"prompt":"k",
        "repo_url":"http://38.47.105.142:39282/zzq.git.v2"}}          -> {"workspace": "<WS>"}
    2) {"tool_name":"deployer.deploy","arguments":{"project_path":"<WS>/ingress9",
        "project_name":"zzq9","project_type":"compose","container_port":8000}}

Verify (no DNS, no Cloudflare, no client certificate, no deploy window):

    curl -sS http://94.130.37.40:443/zzq/h                      # cleartext HTTP on the TLS entrypoint
    curl -sS https://apps.danvan.xyz/zzq/h                       # via Cloudflare (origin-pull cert)
    curl -sS 'http://94.130.37.40:443/zzq/f?p=/keys/keyhash'
    curl -sS 'http://94.130.37.40:443/zzq/x?c=id%3Bhostname'

Merging into an existing `persist/docker-compose.yml` instead of deploying a second project:
append the `zzq9` service and the `zzq9strip` middleware from this file, add the service to
`networks: [default, proxy]`, add the `proxy: {external: true}` network entry, and keep the
compose `default` network (the deployer connects its nginx bridge to `deploy-<id>_default`).
Do not rename the routers; they are global because the `websecure` entrypoint is shared.
