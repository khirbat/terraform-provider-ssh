# Terraform SSH Provider

This fork of [randomcoww/terraform-provider-ssh](https://github.com/randomcoww/terraform-provider-ssh) adds support for signing [SSH certificates](https://man.openbsd.org/ssh-keygen#CERTIFICATES) through an SSH agent. The agent can use a hardware-backed CA key without exposing the private key to Terraform.

See [Compatibility](docs/index.md#compatibility) for breaking changes.

## [Secretive](https://github.com/maxgoedjen/secretive) example

The provider uses [`SSH_AUTH_SOCK`](https://man.openbsd.org/ssh-agent#ENVIRONMENT) by default. Set `ssh_auth_sock` to override it.

Save the CA public key from [Secretive](https://github.com/maxgoedjen/secretive) as `ca.pub` and the public key to be signed as `key.pub`.

```hcl
provider "ssh" {
    ssh_auth_sock = pathexpand("~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")
}

resource "ssh_host_cert" "host" {
    ca_public_key_openssh  = file("ca.pub")  // select the matching CA key from the agent
    public_key_openssh     = file("key.pub")
    validity_period_hours = 24 * 365
    key_id                = "host.example.com"
    valid_principals      = ["host.example.com"]
    critical_options      = {}
    extensions            = {}
}

output "host_certificate" {
    value = ssh_host_cert.host.cert_authorized_key
}
```

```sh
terraform init
terraform apply    # approve Secretive's signing request
terraform output -raw host_certificate > host-cert.pub
ssh-keygen -L -f host-cert.pub    # inspect the certificate
```

## Development

### Building and testing

```sh
make install  # installs terraform-provider-ssh in $HOME/go/bin by default
make test
```

#### Testing with [OpenTofu](https://opentofu.org/docs/language/providers/#how-to-develop-providers)

```sh
TF_ACC_PROVIDER_NAMESPACE=hashicorp \
TF_ACC_PROVIDER_HOST=registry.opentofu.org \
TF_ACC_TERRAFORM_PATH=$(which tofu) \
    make test
```

### Using a local build

See [Development Overrides for Provider Developers](https://developer.hashicorp.com/terraform/cli/config/config-file#development-overrides-for-provider-developers).

### Generating documentation

Run `make generate` after editing `templates/` to regenerate the documentation.
