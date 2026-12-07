// Copyright (c) HashiCorp, Inc.

package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/khirbat/terraform-provider-ssh/internal/provider/attribute_plan_modifier_bool"
)

type commonCert struct {
	certType    uint32
	sshAuthSock types.String
}

type commonCertModel struct {
	CAPrivateKeyPEM     types.String `tfsdk:"ca_private_key_pem"`
	CAPublicKeyOpenSSH  types.String `tfsdk:"ca_public_key_openssh"`
	PublicKeyOpenSSH    types.String `tfsdk:"public_key_openssh"`
	ValidityPeriodHours types.Int64  `tfsdk:"validity_period_hours"`
	KeyID               types.String `tfsdk:"key_id"`
	ValidPrincipals     types.List   `tfsdk:"valid_principals"`
	CriticalOptions     types.Map    `tfsdk:"critical_options"`
	Extensions          types.Map    `tfsdk:"extensions"`
	EarlyRenewalHours   types.Int64  `tfsdk:"early_renewal_hours"`
	ReadyForRenewal     types.Bool   `tfsdk:"ready_for_renewal"`
	ValidityStartTime   types.String `tfsdk:"validity_start_time"`
	ValidityEndTime     types.String `tfsdk:"validity_end_time"`
	CertAuthorizedKey   types.String `tfsdk:"cert_authorized_key"`
	ID                  types.String `tfsdk:"id"`
}

func (r *commonCert) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	certType, principals := "host", "hostnames"
	if r.certType == ssh.UserCert {
		certType, principals = "user", "usernames"
	}

	resp.Schema = schema.Schema{
		// This description is used by the documentation generator and the language server.
		MarkdownDescription: fmt.Sprintf("Create an SSH %s certificate.", certType),

		Attributes: map[string]schema.Attribute{
			"ca_private_key_pem": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Sensitive: true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(
						path.MatchRoot("ca_private_key_pem"),
						path.MatchRoot("ca_public_key_openssh"),
					),
				},
				Description: "Private key of the certificate authority (CA), in PEM or OpenSSH format, used to sign the certificate.",
			},
			"ca_public_key_openssh": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Public key of the certificate authority (CA), in OpenSSH authorized-key format, used to select the matching signing key from an SSH agent.",
			},

			"public_key_openssh": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "SSH public key to sign, in authorized keys format.",
			},
			"validity_period_hours": schema.Int64Attribute{
				Required: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
					int64validator.AtMost(maxDurationHours),
				},
				Description: "Number of hours, after initial issuing, that the certificate will remain valid for.",
			},
			"key_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Description: "Identifier for the certificate.",
			},
			"valid_principals": schema.ListAttribute{
				ElementType: types.StringType,
				Required:    true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.NoNullValues(),
					listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
				},
				Description: fmt.Sprintf("List of %s to use as principals of the certificate.", principals),
			},
			"critical_options": schema.MapAttribute{
				ElementType: types.StringType,
				Required:    true,
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
				Validators: []validator.Map{
					mapvalidator.NoNullValues(),
				},
				Description: "Map of critical options for certificate usage permissions.",
			},
			"extensions": schema.MapAttribute{
				ElementType: types.StringType,
				Required:    true,
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
				Validators: []validator.Map{
					mapvalidator.NoNullValues(),
				},
				Description: "Map of extensions for certificate usage permissions.",
			},

			"early_renewal_hours": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
				Validators: []validator.Int64{
					int64validator.AtLeast(0),
					int64validator.AtMost(maxDurationHours),
				},
				Description: "The resource will consider the certificate to have expired the given number of hours " +
					"before its actual expiry time. This can be useful to deploy an updated certificate in advance of " +
					"the expiration of the current certificate. " +
					"However, the old certificate remains valid until its true expiration time, since this resource " +
					"does not (and cannot) support certificate revocation. " +
					"Also, this advance update can only be performed should the Terraform configuration be applied " +
					"during the early renewal period. (default: `0`)",
			},
			"ready_for_renewal": schema.BoolAttribute{
				Computed: true,
				Default:  booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					attribute_plan_modifier_bool.ReadyForRenewal(),
				},
				Description: "Is the certificate either expired (i.e. beyond the `validity_period_hours`) " +
					"or ready for an early renewal (i.e. within the `early_renewal_hours`)?",
			},
			"validity_start_time": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "The time at which the certificate becomes valid, " +
					"expressed as an [RFC3339](https://tools.ietf.org/html/rfc3339) timestamp.",
			},
			"validity_end_time": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "The time at which the certificate expires, " +
					"expressed as an [RFC3339](https://tools.ietf.org/html/rfc3339) timestamp.",
			},
			"cert_authorized_key": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Signed SSH certificate.",
			},
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Unique identifier for this resource: the certificate serial number.",
			},
		},
	}
}

func (r *commonCert) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	p, ok := req.ProviderData.(*sshProviderModel)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *sshProviderModel, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	tflog.Debug(ctx, "ssh_auth_sock is "+p.SSHAuthSock.String())

	r.sshAuthSock = p.SSHAuthSock
}

func (r *commonCert) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var newState commonCertModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &newState)...)
	if resp.Diagnostics.HasError() {
		return
	}

	certificate, diags := baseCertificate(ctx, &req.Plan)
	if diags.HasError() {
		resp.Diagnostics.Append(diags...)
		return
	}
	certificate.CertType = r.certType

	var signer ssh.Signer
	var err error
	if !newState.CAPrivateKeyPEM.IsNull() {
		signer, err = ssh.ParsePrivateKey([]byte(newState.CAPrivateKeyPEM.ValueString()))

		if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
			resp.Diagnostics.AddAttributeError(path.Root("ca_private_key_pem"),
				"Passphrase-protected private keys are not supported",
				err.Error())
			return
		}

		if err != nil {
			resp.Diagnostics.AddError("Failed to create signer with private key", err.Error())
			return
		}
	}

	if !newState.CAPublicKeyOpenSSH.IsNull() {
		sock := r.sshAuthSock.ValueString()
		if sock == "" {
			resp.Diagnostics.AddError("Missing SSH agent socket",
				"Set ssh_auth_sock in the provider configuration, or set SSH_AUTH_SOCK.")
			return
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", sock)
		if err != nil {
			resp.Diagnostics.AddError("Failed to connect to SSH agent socket: "+sock, err.Error())
			return
		}
		defer conn.Close()

		// Close the connection on cancellation because agent.Signers() and
		// signer.Sign() can block.
		ctx, cancel := context.WithCancel(ctx)

		var wg sync.WaitGroup
		wg.Go(func() {
			<-ctx.Done()
			tflog.Debug(ctx, "Closing agent connection on cancellation")

			err := conn.Close()
			if err != nil {
				tflog.Error(ctx, "conn.Close error: "+err.Error())
			}
		})
		defer wg.Wait()
		defer cancel()

		agent := agent.NewClient(conn)
		signers, err := agent.Signers()
		if err != nil {
			resp.Diagnostics.AddError("Failed to list SSH agent signers", err.Error())
			return
		}

		pubKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(newState.CAPublicKeyOpenSSH.ValueString()))
		if err != nil {
			resp.Diagnostics.AddError("Failed to parse CA public key", err.Error())
			return
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			resp.Diagnostics.AddAttributeError(
				path.Root("ca_public_key_openssh"),
				"Invalid SSH public key",
				"Unexpected data after the public key.",
			)
			return
		}

		pubKeyBytes := pubKey.Marshal()
		for _, s := range signers {
			if bytes.Equal(s.PublicKey().Marshal(), pubKeyBytes) {
				signer = s
				break
			}
		}
		if signer == nil {
			resp.Diagnostics.AddError("No signer found", "")
			return
		}
	}

	pubKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(newState.PublicKeyOpenSSH.ValueString()))
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			path.Root("public_key_openssh"),
			"Failed to parse public_key_openssh",
			err.Error(),
		)
		return
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("public_key_openssh"),
			"Invalid SSH public key",
			"Unexpected data after the public key.",
		)
		return
	}

	cert, ok := pubKey.(*ssh.Certificate)
	if ok {
		resp.Diagnostics.AddAttributeError(
			path.Root("public_key_openssh"),
			"Invalid public_key_openssh",
			"public_key_openssh should be a plain SSH public key, not "+cert.Type(),
		)
		return
	}

	certificate.Key = pubKey
	if err := certificate.SignCert(rand.Reader, signer); err != nil {
		resp.Diagnostics.AddError("Failed to sign certificate", err.Error())
		return
	}

	validFromBytes, err := time.Unix(int64(certificate.ValidAfter), 0).UTC().MarshalText()
	if err != nil {
		resp.Diagnostics.AddError("Failed to serialize validity start time", err.Error())
		return
	}
	validToBytes, err := time.Unix(int64(certificate.ValidBefore), 0).UTC().MarshalText()
	if err != nil {
		resp.Diagnostics.AddError("Failed to serialize validity end time", err.Error())
		return
	}

	newState.ID = types.StringValue(fmt.Sprintf("%d", certificate.Serial))
	newState.CertAuthorizedKey = types.StringValue(string(ssh.MarshalAuthorizedKey(certificate)))
	newState.ValidityStartTime = types.StringValue(string(validFromBytes))
	newState.ValidityEndTime = types.StringValue(string(validToBytes))
	resp.Diagnostics.Append(resp.State.Set(ctx, newState)...)
}

func (r *commonCert) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	modifyStateIfCertificateReadyForRenewal(ctx, req, resp)
}

func (r *commonCert) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	updatedUsingPlan(ctx, &req, resp, &commonCertModel{})
}

func (r *commonCert) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}

func (r *commonCert) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *commonCert) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	modifyPlanIfCertificateReadyForRenewal(ctx, &req, resp)
}

func (*commonCert) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config commonCertModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if config.ValidityPeriodHours.IsNull() || config.ValidityPeriodHours.IsUnknown() {
		return
	}

	if config.EarlyRenewalHours.IsUnknown() {
		return
	}

	if config.ValidityPeriodHours.ValueInt64() > config.EarlyRenewalHours.ValueInt64() {
		return
	}

	resp.Diagnostics.AddAttributeError(
		path.Root("early_renewal_hours"),
		"Invalid early_renewal_hours",
		"early_renewal_hours must be less than validity_period_hours.",
	)
}

func baseCertificate(ctx context.Context, plan *tfsdk.Plan) (*ssh.Certificate, diag.Diagnostics) {
	var diags diag.Diagnostics
	template := &ssh.Certificate{
		Permissions: ssh.Permissions{
			CriticalOptions: make(map[string]string),
			Extensions:      make(map[string]string),
		},
	}

	var keyID string
	diags.Append(plan.GetAttribute(ctx, path.Root("key_id"), &keyID)...)
	if diags.HasError() {
		return nil, diags
	}
	template.KeyId = keyID

	var validityPeriodHours int64
	diags.Append(plan.GetAttribute(ctx, path.Root("validity_period_hours"), &validityPeriodHours)...)
	if diags.HasError() {
		return nil, diags
	}
	now := overridableTimeFunc()
	template.ValidAfter = uint64(now.Unix())
	template.ValidBefore = uint64(now.Add(time.Duration(validityPeriodHours) * time.Hour).Unix())

	var serial [8]byte
	rand.Read(serial[:])
	template.Serial = binary.BigEndian.Uint64(serial[:])

	var validPrincipals types.List
	diags.Append(plan.GetAttribute(ctx, path.Root("valid_principals"), &validPrincipals)...)
	if diags.HasError() {
		return nil, diags
	}
	if !validPrincipals.IsNull() && !validPrincipals.IsUnknown() && len(validPrincipals.Elements()) > 0 {
		for _, v := range validPrincipals.Elements() {
			if vstr, ok := v.(types.String); ok {
				template.ValidPrincipals = append(template.ValidPrincipals, vstr.ValueString())
			}
		}
	}

	var criticalOptions types.Map
	diags.Append(plan.GetAttribute(ctx, path.Root("critical_options"), &criticalOptions)...)
	if diags.HasError() {
		return nil, diags
	}
	if !criticalOptions.IsNull() && !criticalOptions.IsUnknown() && len(criticalOptions.Elements()) > 0 {
		for k, v := range criticalOptions.Elements() {
			if vstr, ok := v.(types.String); ok {
				template.CriticalOptions[k] = vstr.ValueString()
			}
		}
	}

	var extensions types.Map
	diags.Append(plan.GetAttribute(ctx, path.Root("extensions"), &extensions)...)
	if diags.HasError() {
		return nil, diags
	}
	if !extensions.IsNull() && !extensions.IsUnknown() && len(extensions.Elements()) > 0 {
		for k, v := range extensions.Elements() {
			if vstr, ok := v.(types.String); ok {
				template.Extensions[k] = vstr.ValueString()
			}
		}
	}

	return template, nil
}
