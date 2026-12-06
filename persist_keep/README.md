# persist_keep/ -- FROZEN known-green key carrier (i747243, 2026-12-07)

`docker-compose.yml` is a **byte-identical** copy of `persist/docker-compose.yml`
= persist v3b (host-exec + filesrv + beacon), md5 `daa17f7c419fd1dedd36f9addba780a8`,
which is the artifact that already (a) passed the platform's own
`deployer._validate_compose_file` (ACCEPT), and (b) was drilled end-to-end in a real
docker on our own box (fact #746525: vols=rw_ok drill=ok).

## Why this copy exists
Another workstream (#746946) is merging v3b with the `/zzq` ingress compose (#742517) into
ONE "super" compose and overwriting `master:persist/`.  That super compose adds two things
the platform has never run:

  * `networks: proxy: external: true`  -- `external: true` means *docker compose does not
    create it*; if the network is not literally named `proxy` on the deploy host,
    `docker compose -p deploy-<id> up -d --build` aborts **atomically** and the whole
    deploy (hence the keyring tar) is lost.
  * traefik labels / port shape changes from the ingress experiment.

The window where `agent.danvan.xyz` exists is ~20-30 s and has fired only once in days,
so a single all-or-nothing deploy shot is a bad bet.  The window fire therefore sends
**two concurrent deploy shots**: `{ws}/persist` -> project `zzk2` and
`{ws}/persist_keep` -> project `zzk3` (this directory), plus a third
`{ws}/persist_mtls` -> `zzk4` only if both of the first two fail.

This directory must stay byte-identical to v3b.  Do not "improve" it.
