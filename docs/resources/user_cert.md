---
page_title: "ssh_user_cert Resource - ssh"
subcategory: ""
description: |-
  Create an SSH user certificate.
---

# ssh_user_cert (Resource)

Create an SSH user certificate.

Specify exactly one of `ca_private_key_pem` or `ca_public_key_openssh`.

## Example Usage

### CA private key

```hcl
resource "ssh_user_cert" "test1" {
    ca_private_key_pem    = <<EOT
-----BEGIN EC PRIVATE KEY-----
MIHcAgEBBEIBsATI3ZfiYYuonqeRTZeeSo6nETnuywvDk+gukuKlxL8RSdLzNTsM
YKOUACmd6y7TUMXUbqPp9sHLLyXpI2srQ8+gBwYFK4EEACOhgYkDgYYABADTSGB0
t9y4e4nVpREo+V5jytqMKkOOUJnYTKYbm2XN2HPK01zFOJHHNqmu7uBFKNpOmRIM
gi+o3CilfbQfQZ80swDjZnvsOB3Rmca6dzIJdq0P89B8A7GRGq4zDEITtBVdP7WY
QveKd5z7HM3oQk7wRX0lO8AoWQvNOs+3FtW+g3PG7Q==
-----END EC PRIVATE KEY-----
EOT
    public_key_openssh    = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFM5KbXKVwcM545oB+0XUSI032WtFpk1HS+SW/uy72lS6kWpPItr+nuCHf/m0nSJwXr7s5HhY4ZHEgNtF41cl57IAChc2W/2f2genhG85N49UyRAv+Ex2f5WVMi9E973XqNR5t1xcchAfnVOfbc6Dqpfyh7zkwwr8wNm+CbOoQAcqKjoQ=="
    validity_period_hours = 600
    early_renewal_hours   = 300
    key_id                = "testUser"
    valid_principals = [
        "alice",
        "bob",
    ]
    extensions = {
        "permit-X11-forwarding"   = ""
        "permit-agent-forwarding" = ""
        "permit-port-forwarding"  = ""
        "permit-pty"              = ""
    }
    critical_options = {}
}
```

### SSH agent

Set `ca_public_key_openssh` to the public key corresponding to the CA private key held by the SSH agent.

```hcl
resource "ssh_user_cert" "test1" {
    ca_public_key_openssh  = file("ca.pub")
    public_key_openssh     = file("key.pub")
    validity_period_hours = 24
    key_id                = "user-certificate"
    valid_principals      = ["alice"]
    critical_options      = {}
    extensions            = { "permit-pty" = "" }
}
```

## Schema

### Required

- `critical_options` (Map of String) Map of critical options for certificate usage permissions.
- `extensions` (Map of String) Map of extensions for certificate usage permissions.
- `key_id` (String) Identifier for the certificate.
- `public_key_openssh` (String) SSH public key to sign, in authorized keys format.
- `valid_principals` (List of String) List of usernames to use as principals of the certificate.
- `validity_period_hours` (Number) Number of hours, after initial issuing, that the certificate will remain valid for.

### Optional

- `ca_private_key_pem` (String, Sensitive) Private key of the certificate authority (CA), in PEM or OpenSSH format, used to sign the certificate.
- `ca_public_key_openssh` (String) Public key of the certificate authority (CA), in OpenSSH authorized-key format, used to select the matching signing key from an SSH agent.
- `early_renewal_hours` (Number) The resource will consider the certificate to have expired the given number of hours before its actual expiry time. This can be useful to deploy an updated certificate in advance of the expiration of the current certificate. However, the old certificate remains valid until its true expiration time, since this resource does not (and cannot) support certificate revocation. Also, this advance update can only be performed should the Terraform configuration be applied during the early renewal period. (default: `0`)

### Read-Only

- `cert_authorized_key` (String) Signed SSH certificate.
- `id` (String) Unique identifier for this resource: the certificate serial number.
- `ready_for_renewal` (Boolean) Is the certificate either expired (i.e. beyond the `validity_period_hours`) or ready for an early renewal (i.e. within the `early_renewal_hours`)?
- `validity_end_time` (String) The time at which the certificate expires, expressed as an [RFC3339](https://tools.ietf.org/html/rfc3339) timestamp.
- `validity_start_time` (String) The time at which the certificate becomes valid, expressed as an [RFC3339](https://tools.ietf.org/html/rfc3339) timestamp.
