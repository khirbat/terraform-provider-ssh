// Copyright (c) HashiCorp, Inc.

package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure sshProvider satisfies various provider interfaces.
var _ provider.Provider = &sshProvider{}

// sshProvider defines the provider implementation.
type sshProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// sshProviderModel describes the provider data model.
type sshProviderModel struct {
	SSHAuthSock types.String `tfsdk:"ssh_auth_sock"`
}

func (p *sshProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "ssh"
	resp.Version = p.version
}

func (p *sshProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"ssh_auth_sock": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Unix socket path for connecting to an SSH agent. If omitted, the environment variable [`SSH_AUTH_SOCK`](https://man.openbsd.org/ssh-add#SSH_AUTH_SOCK) is used. Used only for resources that set `ca_public_key_openssh`.",
			},
		},
	}
}

func (p *sshProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config sshProviderModel
	diags := req.Config.Get(ctx, &config)

	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.SSHAuthSock.IsNull() {
		config.SSHAuthSock = types.StringValue(os.Getenv("SSH_AUTH_SOCK"))
	}

	resp.ResourceData = &config
}

func (p *sshProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewHostCertResource,
		NewUserCertResource,
	}
}

func (p *sshProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &sshProvider{
			version: version,
		}
	}
}
