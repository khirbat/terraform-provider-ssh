---
page_title: "ssh Provider"
subcategory: ""
description: |-
  A Terraform provider for creating [SSH certificates](https://man.openbsd.org/ssh-keygen#CERTIFICATES).
---

# ssh Provider

A Terraform provider for creating [SSH certificates](https://man.openbsd.org/ssh-keygen#CERTIFICATES).

Certificates can be signed using either a CA private key or an SSH agent.

## Example Usage

```terraform
provider "ssh" {
    ssh_auth_sock = "/tmp/ssh-cS7EnTcBCG/agent.271828"
}
```

## Schema

### Optional

- `ssh_auth_sock` (String) Unix socket path for connecting to an SSH agent. If omitted, the environment variable [`SSH_AUTH_SOCK`](https://man.openbsd.org/ssh-add#SSH_AUTH_SOCK) is used. Used only for resources that set `ca_public_key_openssh`.
