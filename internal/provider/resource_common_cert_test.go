package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	r "github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

type agentOptions struct {
	failList, failSign bool
}

type testAgent struct {
	agent.Agent
	agentOptions
}

func (r testAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if r.failSign {
		return nil, errors.New("signing refused")
	}

	return r.Agent.Sign(key, data)
}

func (r testAgent) List() ([]*agent.Key, error) {
	if r.failList {
		return nil, errors.New("key listing refused")
	}

	return r.Agent.List()
}

func hostCertConfig(providerConfig, caPrivateKey, caPublicKey, keyId string) string {
	return providerConfig + fmt.Sprintf(`
resource "ssh_host_cert" "test" {
	ca_private_key_pem = %s
	ca_public_key_openssh = %s

	public_key_openssh = "%s"
	validity_period_hours = 1
	early_renewal_hours = 0
	key_id = "%s"
	valid_principals = [
		"test1.local",
		"test2.local",
	]
	extensions = {}
	critical_options = {}
}`, caPrivateKey, caPublicKey, inputPublicKeyOpenSSH, keyId)
}

func caPrivateKeyHCL(_ *testing.T) string {
	return fmt.Sprintf(`<<EOT
%s
EOT
`, inputPrivateKey)
}

func caPrivateKeyWithPassphraseHCL(_ *testing.T) string {
	return fmt.Sprintf(`<<EOT
%s
EOT
`, inputPrivateKeyWithPassphrase)
}

func caPublicKeyHCL(t *testing.T) string {
	t.Helper()

	signer, err := ssh.ParsePrivateKey([]byte(inputPrivateKey))
	if err != nil {
		t.Fatal("error parsing inputPrivateKey:", err)
	}
	authorizedKey := ssh.MarshalAuthorizedKey(signer.PublicKey())

	return fmt.Sprintf("%q", authorizedKey)
}

func providerConfigHCL(sock string) string {
	return fmt.Sprintf(`
provider ssh {
	ssh_auth_sock = "%s"
}
`, sock)
}

// listenAgent creates a Unix listener and its cleanup function.
func listenAgent(sockPath string) (net.Listener, func(), error) {
	cleanup := func() {}

	if sockPath == "" {
		dir, err := os.MkdirTemp("", "agent")
		if err != nil {
			return nil, nil, err
		}
		sockPath = filepath.Join(dir, "agent.sock")
		cleanup = func() {
			os.RemoveAll(dir) // FIXME handle error
		}
	}

	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	return listener, cleanup, nil
}

// serveAgent serves connections.
func serveAgent(ctx context.Context, listener net.Listener, keyring agent.Agent) error {
	var wg sync.WaitGroup

	// Allow local shutdown without cancelling the caller's context
	ctx, cancel := context.WithCancel(ctx)

	// shutdown goroutine
	wg.Go(func() {
		<-ctx.Done()
		log.Println("serveAgent()", context.Cause(ctx))
		listener.Close() // unblock listener.Accept()
	})

	var mu sync.Mutex // https://go.dev/doc/faq#atomic_maps
	connections := make(map[net.Conn]struct{})

	addConn := func(conn net.Conn) {
		mu.Lock()
		connections[conn] = struct{}{}
		mu.Unlock()
	}

	deleteConn := func(conn net.Conn) {
		mu.Lock()
		delete(connections, conn)
		mu.Unlock()
	}

	var err error
	i := 0
	for {
		var conn net.Conn

		conn, err = listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("Listener closed")
				err = nil
			}
			cancel() // unblock the shutdown goroutine
			break
		}
		clientID := i
		log.Printf("Connection %d accepted", clientID)
		i++

		addConn(conn)

		wg.Go(func() {
			defer deleteConn(conn)
			defer conn.Close() // okay to ignore error on already closed connection

			err := agent.ServeAgent(keyring, conn)
			if err != nil {
				if errors.Is(err, io.EOF) {
					log.Printf("Connection %d closed by client", clientID)
				} else if errors.Is(err, net.ErrClosed) {
					log.Printf("Connection %d closed by agent shutdown", clientID)
				} else {
					log.Printf("Connection %d error serving agent: %s", clientID, err)
				}
			}
		})
	}

	// Closing the listener leaves accepted connections open
	mu.Lock()
	for conn := range connections {
		conn.Close()
	}
	// must be before wg.Wait() because client handlers defer deleteConn
	mu.Unlock()

	// requires cancel() first because the shutdown goroutine waits on ctx.Done()
	wg.Wait()

	return err
}

// startAgent starts an in-memory SSH agent.
func startAgent(t *testing.T, options ...agentOptions) (net.Listener, agent.Agent) {
	t.Helper()

	listener, cleanup, err := listenAgent("")
	if err != nil {
		t.Fatal("listenAgent() failed:", err)
	}
	t.Cleanup(func() {
		listener.Close()
		cleanup()
	})

	keyring := agent.NewKeyring()
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), nil)
	if err != nil {
		t.Fatal("error generating ecdsa key:", err)
	}

	// Include a key unrelated to the CA to test CA selection
	err = keyring.Add(agent.AddedKey{
		PrivateKey: privateKey,
		Comment:    "resource_common_cert_test.go test key",
	})
	if err != nil {
		t.Fatal("error adding key to keyring:", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		var err error
		if len(options) == 0 {
			err = serveAgent(t.Context(), listener, keyring)
		} else {
			err = serveAgent(t.Context(), listener, testAgent{
				Agent:        keyring,
				agentOptions: options[0],
			})
		}

		if err != nil {
			t.Error("serveAgent() failed:", err)
		}
	})
	t.Cleanup(wg.Wait)

	return listener, keyring
}

func TestResourceHostCertCAConflict(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: hostCertConfig("", caPrivateKeyHCL(t), caPublicKeyHCL(t), keyId1),
				ExpectError: regexp.MustCompile(regexp.QuoteMeta(
					`2 attributes specified when one (and only one) of
[ca_private_key_pem,ca_public_key_openssh] is required`)),
			},
		},
	})
}

func TestResourceHostCertCAMissing(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: hostCertConfig("", "null", "null", keyId1),
				ExpectError: regexp.MustCompile(regexp.QuoteMeta(
					`No attribute specified when one (and only one) of
[ca_private_key_pem,ca_public_key_openssh] is required`)),
			},
		},
	})
}

func TestResourceHostCertRejectsEncryptedCAKey(t *testing.T) {
	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      hostCertConfig("", caPrivateKeyWithPassphraseHCL(t), "null", keyId1),
				ExpectError: regexp.MustCompile("Passphrase-protected private keys are not supported"),
			},
		},
	})
}

func TestResourceHostCertNoSigner(t *testing.T) {
	listener, _ := startAgent(t)
	providerConfig := providerConfigHCL(listener.Addr().String())

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				ExpectError: regexp.MustCompile("No signer found"),
			},
		},
	})
}

func TestResourceHostCertAgentSocketError(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent-asdfg.sock") // non-existent socket
	providerConfig := providerConfigHCL(sock)

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				ExpectError: regexp.MustCompile("Failed to connect to SSH agent socket"),
			},
			{
				Config: hostCertConfig(providerConfig, caPrivateKeyHCL(t), "null", keyId1),

				// Private key signing doesn't need the agent socket.
				Check: r.TestCheckResourceAttrSet("ssh_host_cert.test", "cert_authorized_key"),
			},
		},
	})
}

func TestResourceHostCertAgentSigningError(t *testing.T) {
	listener, keyring := startAgent(t, agentOptions{failSign: true})
	providerConfig := providerConfigHCL(listener.Addr().String())

	privateKey, err := ssh.ParseRawPrivateKey([]byte(inputPrivateKey))
	if err != nil {
		t.Fatal("error parsing inputPrivateKey:", err)
	}

	err = keyring.Add(agent.AddedKey{
		PrivateKey: privateKey,
		Comment:    "resource_common_cert_test.go test key",
	})
	if err != nil {
		t.Fatal("error adding key to keyring:", err)
	}

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				ExpectError: regexp.MustCompile("Failed to sign certificate"),
			},
		},
	})
}

func TestResourceHostCertAgentListError(t *testing.T) {
	listener, _ := startAgent(t, agentOptions{failList: true})
	providerConfig := providerConfigHCL(listener.Addr().String())

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config:      hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				ExpectError: regexp.MustCompile("Failed to list SSH agent signers"),
			},
		},
	})
}

func TestResourceHostCertAgentSigning(t *testing.T) {
	listener, keyring := startAgent(t)
	providerConfig := providerConfigHCL(listener.Addr().String())

	privateKey, err := ssh.ParseRawPrivateKey([]byte(inputPrivateKey))
	if err != nil {
		t.Fatal("error parsing inputPrivateKey:", err)
	}

	err = keyring.Add(agent.AddedKey{
		PrivateKey: privateKey,
		Comment:    "resource_common_cert_test.go test key",
	})
	if err != nil {
		t.Fatal("error adding key to keyring:", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal("error creating signer:", err)
	}

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttr("ssh_host_cert.test", "validity_start_time", "2023-01-01T12:00:00Z"),
					r.TestCheckResourceAttr("ssh_host_cert.test", "validity_end_time", "2023-01-01T13:00:00Z"),
					r.TestCheckResourceAttr("ssh_host_cert.test", "ready_for_renewal", "false"),
					r.TestCheckResourceAttrWith("ssh_host_cert.test", "cert_authorized_key", func(value string) error {
						cert, err := parseCert(value)
						if err != nil {
							return err
						}

						if !bytes.Equal(cert.SignatureKey.Marshal(), signer.PublicKey().Marshal()) {
							return fmt.Errorf("certificate not signed by inputPrivateKey")
						}

						hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(inputPublicKeyOpenSSH))
						if err != nil {
							return fmt.Errorf("error parsing inputPublicKeyOpenSSH: %w", err)
						}

						if !bytes.Equal(cert.Key.Marshal(), hostKey.Marshal()) {
							return fmt.Errorf("certificate contains a different host public key")
						}

						// Verify the certificate signature
						checker := ssh.CertChecker{Clock: overridableTimeFunc}
						if err := checker.CheckCert("test1.local", cert); err != nil {
							return fmt.Errorf("invalid certificate: %w", err)
						}

						if expected, got := keyId1, cert.KeyId; got != expected {
							return fmt.Errorf("incorrect KeyId: %v, wanted %v", got, expected)
						}

						if expected, got := uint32(ssh.HostCert), cert.CertType; got != expected {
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

						permissions := map[string]string{}
						if expected, got := permissions, cert.Extensions; !reflect.DeepEqual(got, expected) {
							return fmt.Errorf("incorrect Permissions.Extensions: expected: %#v actual: %#v", expected, got)
						}

						criticalOptions := map[string]string{}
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

func TestResourceHostCertAgentSocketOverride(t *testing.T) {
	listener, keyring := startAgent(t)
	providerConfig := providerConfigHCL(listener.Addr().String())

	privateKey, err := ssh.ParseRawPrivateKey([]byte(inputPrivateKey))
	if err != nil {
		t.Fatal("error parsing inputPrivateKey:", err)
	}

	err = keyring.Add(agent.AddedKey{
		PrivateKey: privateKey,
		Comment:    "resource_common_cert_test.go test key",
	})
	if err != nil {
		t.Fatal("error adding key to keyring:", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal("error creating signer:", err)
	}

	sock := filepath.Join(t.TempDir(), "agent-zxcvb.sock")

	t.Setenv("SSH_AUTH_SOCK", sock)

	r.UnitTest(t, r.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		PreCheck:                 setTimeForTest("2023-01-01T12:00:00Z"),
		Steps: []r.TestStep{
			{
				Config: hostCertConfig(providerConfig, "null", caPublicKeyHCL(t), keyId1),
				Check: r.ComposeAggregateTestCheckFunc(
					r.TestCheckResourceAttrWith("ssh_host_cert.test", "cert_authorized_key", func(value string) error {
						pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(value))
						if err != nil {
							return fmt.Errorf("error parsing cert: %s", err)
						}
						cert, ok := pubKey.(*ssh.Certificate)
						if !ok {
							return fmt.Errorf("got wrong type for public key")
						}

						if !bytes.Equal(cert.SignatureKey.Marshal(), signer.PublicKey().Marshal()) {
							return fmt.Errorf("certificate not signed by inputPrivateKey")
						}

						// Verify the certificate signature
						checker := ssh.CertChecker{Clock: overridableTimeFunc}
						if err := checker.CheckCert("test1.local", cert); err != nil {
							return fmt.Errorf("invalid certificate: %w", err)
						}
						return nil
					}),
				),
			},
		},
	})
}
