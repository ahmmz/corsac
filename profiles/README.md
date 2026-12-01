# Collection Profiles

A collection profile is a YAML document that defines the files, directories, and command outputs `corsac collect` retrieves from hosts with confirmed shell access.

The `default` profile is compiled into the binary and runs automatically when `--profile` is omitted:

```bash
corsac collect
```

## Example profiles

The templates in [`examples/`](examples/) cover common post-exploitation targets. They are not embedded in the binary. Copy a template into `.corsac/profiles/` (or `{data-dir}/profiles/`) to use or customize it.

| File | Description |
|---|---|
| [`ssh-keys.yaml`](examples/ssh-keys.yaml) | User and system SSH private/public keys, `authorized_keys`, client configs, and active agent identities |
| [`web-server.yaml`](examples/web-server.yaml) | Nginx and Apache configurations, virtual hosts, TLS certificates, `.env` files, and web logs |
| [`docker-host.yaml`](examples/docker-host.yaml) | Docker daemon and client configs, running containers, images, networks, volumes, Compose files, and socket permissions |
| [`advanced.yaml`](examples/advanced.yaml) | Reference profile showing glob patterns, privilege requirements (`sudo`, `root`), tar-compressed directories, and exclude rules |
| [`wildcard.yaml`](examples/wildcard.yaml) | Pattern reference for `*`, `?`, `[abc]`, `[a-z]`, and `[!abc]` wildcards across files and directories |

## Using and validating custom profiles

Copy an example into `.corsac/profiles/`, edit it as needed, and validate its schema before running collection:

```bash
cp profiles/examples/web-server.yaml .corsac/profiles/web-server.yaml
corsac collect profiles validate .corsac/profiles/web-server.yaml
```

List installed profiles in the workspace or inspect a profile's targets:

```bash
corsac collect profiles
corsac collect profiles --name web-server
```

Run collection with the custom profile:

```bash
corsac collect --profile web-server
```

Note that `corsac collect --profile <name>` loads `.corsac/profiles/<name>.yaml` by filename.

## Schema overview

A profile must define `name` and at least one entry under `files`, `directories`, or `commands`. Unknown YAML fields are rejected during validation.

```yaml
name: "cloud-creds"
description: "Harvest cloud and cluster credentials"
version: "1.0"

files:
  - path: "/home/*/.git-credentials"
    description: "Git credential store across user homes"
    max_size_mb: 1
    max_files: 60
    required_privilege: sudo

directories:
  - path: "~/.aws"
    description: "AWS CLI configuration and credentials"
    max_size_mb: 5
    max_files: 50
    exclude_patterns:
      - "*.log"

  - path: "/etc/kubernetes"
    description: "Kubernetes node manifests and kubeconfigs"
    max_size_mb: 20
    compressed: true
    required_privilege: root

commands:
  - name: "aws_caller_identity"
    command: "aws sts get-caller-identity 2>/dev/null || true"
    description: "Active AWS IAM identity"
    timeout_seconds: 10
    abort_on_failure: false
```

### Target options

- **Wildcards and tilde expansion**: `path` supports `~` (expanded to the login user's home directory) and shell globs (`*`, `?`, `[...]`). Full remote paths are preserved under `<session>/files/` and `<session>/directories/` so matches from `/home/alice/.bashrc` and `/home/bob/.bashrc` never overwrite each other.
- **`required_privilege`**: Accepts `none` (default), `sudo`, or `root`. When a host's highest-privilege credential does not satisfy `required_privilege`, Corsac marks that item `skipped` and continues with the rest of the profile.
- **`compressed`**: When `true` on a directory target, Corsac streams a `.tar.gz` archive from the remote host instead of walking individual files over SFTP. Use `compressed: true` for directories with many small files. Note that `max_files` and `exclude_patterns` apply only to non-compressed SFTP directory transfers.
- **`max_size_mb` and `max_files`**: For `files`, `max_size_mb` bounds each individual file and `max_files` caps how many wildcard matches are downloaded. For `directories`, `max_size_mb` bounds the total directory transfer size.
- **`abort_on_failure`**: Defaults to `false` (failed or missing items are recorded in `collection_items` and collection continues). Set `true` only when a failure should stop the rest of the host session.

For the complete field-by-field specification and constraints, see the [Configuration Reference](../docs/configuration-reference.md).
