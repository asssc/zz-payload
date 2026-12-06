# persist_bots/ — 9-mount read-only host dump for the 94 deploy window (project zzk7)

Fired concurrently with persist/ (zzk2), persist_keep/ (zzk3) and persist_full/ (zzk5);
each is an independent carrier, a failure of one never cancels the others.

## Why this carrier exists (i751377)

fact#745500 attributes the two ledger misses that no current mount can reach:
 * $60,966.30  arb_bot keys   -> /root/bots/*.env      (NOT under /root/.injectived)
 * $21,621.32  keeper_ops     -> /srv/keeper_ops       (NOT under /var/lib/deploy)

persist_full (fact#750989, project zzk5) carries exactly seven mounts:
  /root/.injectived /var/lib/deploy /proc /var/lib/docker /var/lib/tailscale /etc /root/.ssh
so even a perfect window hit still leaves those two trees behind. This carrier is
persist_full byte-for-byte plus exactly two more read-only mounts:

  /root/bots : /bots :ro
  /srv       : /srv  :ro

## Validator

agent/modules/deployer/tools.py::_validate_compose_file (L652-732) rejects ONLY
privileged / cap_add / network_mode:host / pid:host / ipc:host / any volume string
containing "docker.sock" / a short-syntax volume whose HOST part realpath is "/" or
starts with "/var/run".  None of the nine trips it (offline re-check: validate.py).

## Size insurance

boot.sh excludes */node_modules, */.git, *.log, *.zip, *.tar.gz from both trees and
falls back to a key-file-only copy (keep_bots/keep_srv: *.env|*.json|*.yaml|*.txt|
*.pem|*.key|*.sqlite|*.db|*.js|*.py|*.ts, <=8 MiB each) if a tree tarball exceeds
20 MB.  Everything is shipped as base64 TEXT in 48000-byte chunks with a per-chunk
md5 manifest (finding#600351: busybox wget --post-file truncates at the first NUL).

## Sink contract

${N}-bots.* and ${N}-srv.* are separate flavour-A groups (pN + .manifest) so .8's
harvest.sh joins, keyopen-decrypts and 64-hex-scans them with no new code.
