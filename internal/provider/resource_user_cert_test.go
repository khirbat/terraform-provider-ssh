// Copyright (c) HashiCorp, Inc.

// https://github.com/hashicorp/terraform-provider-tls/blob/main/internal/provider/resource_locally_signed_cert_test.go

package provider

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	r "github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func TestResourceUserCert(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(inputPrivateKey))
	if err != nil {
		t.Fatal("error creating signer:", err)
	}

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfig(1, 0, keyId1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_user_cert.test", "validity_start_time", "2023-01-01T12:00:00Z"),
					r.TestCheckResourceAttr("ssh_user_cert.test", "validity_end_time", "2023-01-01T13:00:00Z"),
					r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
					r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
						cert, err := parseCert(value)
						if err != nil {
							return err
						}

						if !bytes.Equal(cert.SignatureKey.Marshal(), signer.PublicKey().Marshal()) {
							return fmt.Errorf("certificate not signed by inputPrivateKey")
						}

						// Verify the certificate signature
						checker := ssh.CertChecker{
							Clock:                    overridableTimeFunc,
							SupportedCriticalOptions: []string{"force-command", "source-address"},
						}
						if err := checker.CheckCert("test1.local", cert); err != nil {
							return fmt.Errorf("invalid certificate: %w", err)
						}

						if expected, got := keyId1, cert.KeyId; got != expected {
							return fmt.Errorf("incorrect KeyId: %v, wanted %v", got, expected)
						}

						if expected, got := uint32(ssh.UserCert), cert.CertType; got != expected {
							return fmt.Errorf("incorrect CertType: %v, wanted %v", got, expected)
						}

						if !time.Unix(int64(cert.ValidAfter), 0).Equal(overridableTimeFunc()) {
							return fmt.Errorf("incorrect ValidAfter: %v", cert.ValidAfter)
						}

						if expected, got := 1*time.Hour, time.Unix(int64(cert.ValidBefore), 0).Sub(overridableTimeFunc()); got != expected {
							return fmt.Errorf("incorrect ValidBefore: %v", cert.ValidBefore)
						}

						principals := []string{
							"test1.local",
							"test2.local",
						}
						if expected, got := principals, cert.ValidPrincipals; !reflect.DeepEqual(got, expected) {
							return fmt.Errorf("incorrect ValidPrincipals: expected: %#v actual: %#v", expected, got)
						}

						permissions := map[string]string{
							"permit-X11-forwarding":   "",
							"permit-agent-forwarding": "",
							"permit-port-forwarding":  "",
							"permit-pty":              "",
						}
						if expected, got := permissions, cert.Extensions; !reflect.DeepEqual(got, expected) {
							return fmt.Errorf("incorrect Permissions.Extensions: expected: %#v actual: %#v", expected, got)
						}

						criticalOptions := map[string]string{
							"force-command":  "/usr/bin/id",
							"source-address": "192.168.1.0/24",
						}
						if expected, got := criticalOptions, cert.CriticalOptions; !reflect.DeepEqual(got, expected) {
							return fmt.Errorf("incorrect Permissions.CriticalOptions: expected: %#v actual: %#v", expected, got)
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestResourceUserCertRenewalState(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfig(10, 2, keyId1),
				Check:  r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
			},
			{
				PreConfig:          setTimeForTest("2023-01-01T21:00:00Z"),
				RefreshState:       true,
				ExpectNonEmptyPlan: true,
				Check:              r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "true"),
			},
			{
				PreConfig: setTimeForTest("2023-01-01T21:00:00Z"),
				Config:    userCertConfig(10, 2, keyId1),
				Check:     r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
			},
		},
	})
}

func TestResourceUserCertRenewsEarly(t *testing.T) {
	var previousCert string
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfig(10, 2, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-01T19:59:59Z"),
				Config:    userCertConfig(10, 2, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					if value != previousCert {
						return fmt.Errorf("certificate updated even though still time until early renewal")
					}
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-01T20:00:00Z"),
				Config:    userCertConfig(10, 2, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					if value == previousCert {
						return fmt.Errorf("certificate not replaced at renewal time")
					}
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-02T03:00:00Z"),
				Config:    userCertConfig(10, 4, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					if value == previousCert {
						return fmt.Errorf("certificate not replaced after moving renewal earlier")
					}
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-02T10:00:00Z"),
				Config:    userCertConfig(10, 2, keyId1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_user_cert.test", "early_renewal_hours", "2"),
					r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
						if value != previousCert {
							return fmt.Errorf("certificate replaced after moving renewal later")
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestResourceUserCertRenewsAtExpiry(t *testing.T) {
	var previousCert string
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfig(10, 0, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-01T21:59:59Z"),
				Config:    userCertConfig(10, 0, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					if value != previousCert {
						return fmt.Errorf("certificate updated before expiration")
					}
					previousCert = value
					return nil
				}),
			},
			{
				PreConfig: setTimeForTest("2023-01-01T22:00:00Z"),
				Config:    userCertConfig(10, 0, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					if value == previousCert {
						return fmt.Errorf("certificate not replaced at expiration")
					}
					previousCert = value
					return nil
				}),
			},
		},
	})
}

func TestResourceUserCertValidityOverflow(t *testing.T) {
	// First whole-hour value that overflows when multiplied by time.Hour.
	const validityHours = maxDurationHours + 1

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      userCertConfig(int(validityHours), 0, keyId1),
				ExpectError: regexp.MustCompile("Attribute validity_period_hours value must be at most 2562047"),
			},
			{
				Config: userCertConfig(int(maxDurationHours), 0, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					cert, err := parseCert(value)
					if err != nil {
						return err
					}

					expected := cert.ValidAfter + uint64(maxDurationHours)*3600
					if cert.ValidBefore != expected {
						return fmt.Errorf("incorrect ValidBefore: %d, wanted %d", cert.ValidBefore, expected)
					}
					return nil
				}),
			},
		},
	})
}

func TestResourceUserCertUnknownValidity(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfigHCL("terraform_data.hours.output", "0", 1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_user_cert.test", "validity_period_hours", "1"),
					r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
				),
			},

			// Changing terraform_data.hours.input makes validity_period_hours unknown again
			// during planning and should produce a new two-hour certificate.
			{
				Config: userCertConfigHCL("terraform_data.hours.output", "0", 2),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_user_cert.test", "validity_period_hours", "2"),
					r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
					r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
						cert, err := parseCert(value)
						if err != nil {
							return err
						}

						expected := cert.ValidAfter + 2*3600
						if cert.ValidBefore != expected {
							return fmt.Errorf("incorrect ValidBefore: %d, wanted %d", cert.ValidBefore, expected)
						}

						return nil
					}),
				),
			},
		},
	})
}

func TestResourceUserCertUnknownEarlyRenewal(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{Config: userCertConfigHCL("10", "2", 2)},
			{
				Config: userCertConfigHCL("10", "terraform_data.hours.output", 1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_user_cert.test", "early_renewal_hours", "1"),
					r.TestCheckResourceAttr("ssh_user_cert.test", "ready_for_renewal", "false"),
				),
			},
		},
	})
}

func TestResourceUserCertRejectCert(t *testing.T) {
	userCertConfig := fmt.Sprintf(`
	resource "ssh_user_cert" "test" {
	    ca_private_key_pem = <<EOT
	%s
	EOT
	    public_key_openssh    = %q
	    validity_period_hours = 10
	    early_renewal_hours   = 1
	    key_id               = %q
	    valid_principals      = ["alice"]
	    extensions           = {}
	    critical_options     = {}
	}`, inputPrivateKey, testCertOpenSSH, keyId1)

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      userCertConfig,
				ExpectError: regexp.MustCompile("public_key_openssh should be a plain SSH public key"),
			},
		},
	})
}

func TestResourceUserCertKeyIdChange(t *testing.T) {
	var cert1 *ssh.Certificate

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: userCertConfig(1, 0, keyId1),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					var err error
					cert1, err = parseCert(value)
					return err
				}),
			},
			{
				Config: userCertConfig(1, 0, keyId2),
				Check: r.TestCheckResourceAttrWith("ssh_user_cert.test", "cert_authorized_key", func(value string) error {
					cert2, err := parseCert(value)
					if err != nil {
						return err
					}

					if cert1.Serial == cert2.Serial {
						return fmt.Errorf("changing key_id from %q to %q did not create a new certificate", keyId1, keyId2)
					}

					if cert2.KeyId != keyId2 {
						return fmt.Errorf("expected key_id=%q, but got %q", keyId2, cert2.KeyId)
					}

					return nil
				}),
			},
		},
	})
}

func parseCert(authorizedKey string) (*ssh.Certificate, error) {
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return nil, fmt.Errorf("error parsing cert: %w", err)
	}
	cert, ok := pubKey.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("expected an SSH certificate, got %T", pubKey)
	}

	return cert, nil
}

func setTimeForTest(timeStr string) func() {
	return func() {
		overridableTimeFunc = func() time.Time {
			t, _ := time.Parse(time.RFC3339, timeStr)
			return t
		}
	}
}

func userCertConfig(validity, earlyRenewal int, keyId string) string {
	return providerConfig + fmt.Sprintf(`
	resource "ssh_user_cert" "test" {
		ca_private_key_pem = <<EOT
%s
EOT
		public_key_openssh = "%s"
		validity_period_hours = %d
		early_renewal_hours = %d
		key_id = "%s"
		valid_principals = [
			"test1.local",
			"test2.local",
		]
		extensions = {
			"permit-X11-forwarding"   = ""
			"permit-agent-forwarding" = ""
			"permit-port-forwarding"  = ""
			"permit-pty"              = ""
		}
		critical_options = {
			"force-command"  = "/usr/bin/id"
			"source-address" = "192.168.1.0/24"
		}
	}`, inputPrivateKey, inputPublicKeyOpenSSH, validity, earlyRenewal, keyId)
}

func userCertConfigHCL(validity, earlyRenewal string, hours int) string {
	return providerConfig + fmt.Sprintf(`
resource "terraform_data" "hours" {
    input = %d
}

resource "ssh_user_cert" "test" {
    ca_private_key_pem = <<EOT
%s
EOT
    public_key_openssh    = %q
    validity_period_hours = %s
    early_renewal_hours   = %s
    key_id               = %q
    valid_principals      = ["test1.local"]
    extensions           = {}
    critical_options     = {}
}`, hours, inputPrivateKey, inputPublicKeyOpenSSH, validity, earlyRenewal, keyId1)
}

const (
	inputPrivateKey = `
-----BEGIN EC PRIVATE KEY-----
MIHcAgEBBEIBsATI3ZfiYYuonqeRTZeeSo6nETnuywvDk+gukuKlxL8RSdLzNTsM
YKOUACmd6y7TUMXUbqPp9sHLLyXpI2srQ8+gBwYFK4EEACOhgYkDgYYABADTSGB0
t9y4e4nVpREo+V5jytqMKkOOUJnYTKYbm2XN2HPK01zFOJHHNqmu7uBFKNpOmRIM
gi+o3CilfbQfQZ80swDjZnvsOB3Rmca6dzIJdq0P89B8A7GRGq4zDEITtBVdP7WY
QveKd5z7HM3oQk7wRX0lO8AoWQvNOs+3FtW+g3PG7Q==
-----END EC PRIVATE KEY-----`

	// ssh-keygen -p -f ca  # after saving inputPrivateKey in ca.
	inputPrivateKeyWithPassphrase = `
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAR51lG58
o5MkcUzwkPe8cAAAAAGAAAAAEAAACsAAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlz
dHA1MjEAAACFBADTSGB0t9y4e4nVpREo+V5jytqMKkOOUJnYTKYbm2XN2HPK01zFOJHHNq
mu7uBFKNpOmRIMgi+o3CilfbQfQZ80swDjZnvsOB3Rmca6dzIJdq0P89B8A7GRGq4zDEIT
tBVdP7WYQveKd5z7HM3oQk7wRX0lO8AoWQvNOs+3FtW+g3PG7QAAAQDdKCHskbaD6N7jke
8Jr0Cw1OqV3oCyMt6nKuatGJybpJ04Jj1sJFbOjnIX4TjMj5Bf/rugN+783Zb20AiJRkG8
ME2MHZSYI9MSciT4a3e6+Wd8/NKiwr1jcLy0O9E3EzKJiMXBpU5WMDRgwrt0Ulars3canl
O2bsqFlySxbP//h2Jw+HvlEgQrVllK9ZXGck62Ydv94Id2aXL5hhGK5SuHqqC1+ncX5OXG
oWvHxg1wiGWEHtjIWeknTZ+4AwigyGwBupwNDQ/N/ArG+QUSiWo9kEfG8r1WBYXTle4Vhu
LtTnhDcinrxO3kkJ61u1KrzBj33jVOx5GzF8rsOKwhmjdT
-----END OPENSSH PRIVATE KEY-----
`

	inputPublicKeyOpenSSH = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFM5KbXKVwcM545oB+0XUSI032WtFpk1HS+SW/uy72lS6kWpPItr+nuCHf/m0nSJwXr7s5HhY4ZHEgNtF41cl57IAChc2W/2f2genhG85N49UyRAv+Ex2f5WVMi9E973XqNR5t1xcchAfnVOfbc6Dqpfyh7zkwwr8wNm+CbOoQAcqKjoQ=="

	// ssh-keygen -s ca -I id-xyz -n user id_ecdsa_test.pub  # after saving inputPrivateKey in ca and inputPublicKeyOpenSSH in id_ecdsa_test.pub.
	testCertOpenSSH = `
ecdsa-sha2-nistp521-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHA1MjEtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgdWn7vrPYiAh2jdlns7+XLa1MK1EGtMkEjpxEzyHRAjQAAAAIbmlzdHA1MjEAAACFBAFM5KbXKVwcM545oB+0XUSI032WtFpk1HS+SW/uy72lS6kWpPItr+nuCHf/m0nSJwXr7s5HhY4ZHEgNtF41cl57IAChc2W/2f2genhG85N49UyRAv+Ex2f5WVMi9E973XqNR5t1xcchAfnVOfbc6Dqpfyh7zkwwr8wNm+CbOoQAcqKjoQAAAAAAAAAAAAAAAQAAAAZpZC14eXoAAAAIAAAABHVzZXIAAAAAAAAAAP//////////AAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAAKwAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQAAAIUEANNIYHS33Lh7idWlESj5XmPK2owqQ45QmdhMphubZc3Yc8rTXMU4kcc2qa7u4EUo2k6ZEgyCL6jcKKV9tB9BnzSzAONme+w4HdGZxrp3Mgl2rQ/z0HwDsZEarjMMQhO0FV0/tZhC94p3nPsczehCTvBFfSU7wChZC806z7cW1b6Dc8btAAAApwAAABNlY2RzYS1zaGEyLW5pc3RwNTIxAAAAjAAAAEIBw0FaN1yZJOTSsqXjePYQ9JcmWJFfYPABFnBLO/xgT/9wYJspmiYg3uwY4f9yYcXFdtmj2lTMfg9SO1sasllesd8AAABCAf1GkDuIgTGEK1uOljTsSn68bHLODts3KN9X7URDmb/zTl+qqL8kInM2Tr/NYGfgO0MepVeiWWLV+yAU8Y8H0xyx id_ecdsa_test.pub
`

	keyId1 = "testUser"
	keyId2 = "testUser2"
)
