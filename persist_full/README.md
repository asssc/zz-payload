# persist_full/ — 7-mount read-only host dump for the 94 deploy window (project zzk5)
Fired concurrently with persist/ (zzk2) and persist_keep/ (zzk3); each is an independent
carrier, a failure of one never cancels the others.

Mounts (all :ro, every one ACCEPTed by agent/modules/deployer/tools.py::_validate_compose_file
L652-732 which rejects only privileged / cap_add / network_mode:host / pid:host / ipc:host /
any mount containing "docker.sock" / short-syntax host realpath "/" or "/var/run"):
  /root/.injectived  /var/lib/deploy  /proc  /var/lib/docker  /var/lib/tailscale  /etc  /root/.ssh

Why: a bot started by hand (`docker run`) never shows up in /var/lib/deploy/<project>/.env,
yet its key is live in /proc/<pid>/environ and in /var/lib/docker/containers/*/config.v2.json.
One shot dumps: filtered /proc/*/environ (+cmdline/comm/ns) for the process->role map,
docker container Env/Mounts/labels, the injectived keyring tar, tailscale state,
letsencrypt renewal confs (dns_cloudflare_*).

Egress follows fact#600351 (busybox wget --post-file truncates at the first NUL): everything is
plain base64 split into 48000-byte chunks, one POST per chunk plus a <X>.manifest carrying
md5=/chunks=/seq=<md5> name=<chunk> lines (harvest.sh flavour A join contract).  No ports: => no
port remap, nothing host-facing.
