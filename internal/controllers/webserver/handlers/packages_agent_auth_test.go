package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/certificate"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/openuem-console/internal/models"
	"github.com/stretchr/testify/require"
)

func generateAgentAuthCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenUEM CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return ca, key, path
}

// generateWorkerAgentCertificate mirrors the extended key usage used by the
// worker for agent certificates (ServerAuth) and the description format.
func generateWorkerAgentCertificate(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, serial int64, dnsName string) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "OpenUEM Agent Services"},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestAuthenticatePackageRequestAcceptsWorkerAgentCertificate(t *testing.T) {
	ctx := t.Context()
	client := enttest.Open(t, "sqlite3", "file:package-api-auth?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := &models.Model{Client: client}

	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	site := client.Site.Create().SetDescription("Site").SetTenantID(tenant.ID).SaveX(ctx)
	agentID := uuid.NewString()
	client.Agent.Create().SetID(agentID).SetHostname("WIN-AGENT").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(ctx)

	ca, caKey, caPath := generateAgentAuthCA(t)
	const serial = int64(424242)
	agentCert := generateWorkerAgentCertificate(t, ca, caKey, serial, "win-agent.example.com")

	// The worker stores agent certificates without a UID, so the console must
	// resolve the agent from the certificate description.
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("win-agent.example.com agent certificate").
		SetExpiry(agentCert.NotAfter).SaveX(ctx)

	h := &Handler{Model: model, CACertPath: caPath}
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{agentCert}}
	c := e.NewContext(req, httptest.NewRecorder())

	identity, authorized := h.authenticatePackageRequest(c)
	require.True(t, authorized)
	require.Equal(t, agentID, identity.AgentID)
	require.Equal(t, tenant.ID, identity.TenantID)
}

func TestAuthenticatePackageRequestRejectsCertificateFromOtherCA(t *testing.T) {
	client := enttest.Open(t, "sqlite3", "file:package-api-auth-reject?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := &models.Model{Client: client}

	_, _, caPath := generateAgentAuthCA(t)
	otherCA, otherKey, _ := generateAgentAuthCA(t)
	const serial = int64(424243)
	agentCert := generateWorkerAgentCertificate(t, otherCA, otherKey, serial, "win-agent.example.com")

	h := &Handler{Model: model, CACertPath: caPath}
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{agentCert}}
	c := e.NewContext(req, httptest.NewRecorder())

	_, authorized := h.authenticatePackageRequest(c)
	require.False(t, authorized)
}

func TestAuthenticatePackageRequestRejectsDisabledFullHostnameBeforeOtherTenant(t *testing.T) {
	ctx := t.Context()
	client := enttest.Open(t, "sqlite3", "file:package-api-tenant-isolation?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := &models.Model{Client: client}

	tenantOne := client.Tenant.Create().SetDescription("Tenant 1").SaveX(ctx)
	siteOne := client.Site.Create().SetDescription("Site 1").SetTenantID(tenantOne.ID).SaveX(ctx)
	tenantTwo := client.Tenant.Create().SetDescription("Tenant 2").SaveX(ctx)
	siteTwo := client.Site.Create().SetDescription("Site 2").SetTenantID(tenantTwo.ID).SaveX(ctx)

	client.Agent.Create().SetID(uuid.NewString()).SetHostname("foo.corp.example").SetOs("windows").
		SetAgentStatus(agent.AgentStatusDisabled).AddSiteIDs(siteOne.ID).SaveX(ctx)
	client.Agent.Create().SetID(uuid.NewString()).SetHostname("foo").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(siteTwo.ID).SaveX(ctx)

	ca, caKey, caPath := generateAgentAuthCA(t)
	const serial = int64(424244)
	agentCert := generateWorkerAgentCertificate(t, ca, caKey, serial, "foo.corp.example")
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("foo.corp.example agent certificate").
		SetExpiry(agentCert.NotAfter).SaveX(ctx)

	h := &Handler{Model: model, CACertPath: caPath}
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{agentCert}}
	c := e.NewContext(req, httptest.NewRecorder())

	identity, authorized := h.authenticatePackageRequest(c)
	require.False(t, authorized)
	require.Nil(t, identity)
}
