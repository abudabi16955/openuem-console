package models

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/certificate"
	"github.com/open-uem/ent/enttest"
	"github.com/stretchr/testify/require"
)

func newPackageAgentFixture(t *testing.T) (context.Context, *ent.Client, *Model, *ent.Tenant, *ent.Site) {
	t.Helper()
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:package-agent-auth?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { client.Close() })
	model := &Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	site := client.Site.Create().SetDescription("Site").SetTenantID(tenant.ID).SaveX(ctx)
	return ctx, client, model, tenant, site
}

func TestAuthenticatePackageAgentUsesCertificateUID(t *testing.T) {
	ctx, client, model, tenant, site := newPackageAgentFixture(t)
	agentID := uuid.NewString()
	client.Agent.Create().SetID(agentID).SetHostname("win-uid").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(ctx)

	const serial = int64(1001)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetUID(agentID).SetDescription("win-uid.example.com agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	gotAgent, gotTenant, err := model.AuthenticatePackageAgent(ctx, serial)
	require.NoError(t, err)
	require.Equal(t, agentID, gotAgent)
	require.Equal(t, tenant.ID, gotTenant)
}

func TestAuthenticatePackageAgentResolvesLegacyCertificateWithoutUID(t *testing.T) {
	ctx, client, model, tenant, site := newPackageAgentFixture(t)
	agentID := uuid.NewString()
	client.Agent.Create().SetID(agentID).SetHostname("WIN-PO519SDSVG3").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(ctx)

	const serial = int64(6984370394570168454)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("win-po519sdsvg3.example.com agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	gotAgent, gotTenant, err := model.AuthenticatePackageAgent(ctx, serial)
	require.NoError(t, err)
	require.Equal(t, agentID, gotAgent)
	require.Equal(t, tenant.ID, gotTenant)
}

func TestAuthenticatePackageAgentRejectsAmbiguousHostname(t *testing.T) {
	ctx, client, model, _, site := newPackageAgentFixture(t)
	for _, id := range []string{uuid.NewString(), uuid.NewString()} {
		client.Agent.Create().SetID(id).SetHostname("duplicate-host").SetOs("windows").
			SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(ctx)
	}

	const serial = int64(1002)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("duplicate-host.example.com agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	_, _, err := model.AuthenticatePackageAgent(ctx, serial)
	require.ErrorContains(t, err, "ambiguous")
}

func TestAuthenticatePackageAgentRejectsDisabledAgent(t *testing.T) {
	ctx, client, model, _, site := newPackageAgentFixture(t)
	client.Agent.Create().SetID(uuid.NewString()).SetHostname("disabled-host").SetOs("windows").
		SetAgentStatus(agent.AgentStatusDisabled).AddSiteIDs(site.ID).SaveX(ctx)

	const serial = int64(1003)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("disabled-host.example.com agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	_, _, err := model.AuthenticatePackageAgent(ctx, serial)
	require.Error(t, err)
}

func TestAuthenticatePackageAgentRejectsDisabledFullNameInsteadOfOtherTenantShortName(t *testing.T) {
	ctx, client, model, _, siteOne := newPackageAgentFixture(t)
	tenantTwo := client.Tenant.Create().SetDescription("Tenant 2").SaveX(ctx)
	siteTwo := client.Site.Create().SetDescription("Site 2").SetTenantID(tenantTwo.ID).SaveX(ctx)

	// Full hostname owner exists in tenant 1 but is disabled. The certificate
	// stays valid, so it must be rejected instead of falling back to the short
	// hostname "foo" that belongs to an enabled agent in tenant 2.
	client.Agent.Create().SetID(uuid.NewString()).SetHostname("foo.corp.example").SetOs("windows").
		SetAgentStatus(agent.AgentStatusDisabled).AddSiteIDs(siteOne.ID).SaveX(ctx)
	client.Agent.Create().SetID(uuid.NewString()).SetHostname("foo").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(siteTwo.ID).SaveX(ctx)

	const serial = int64(1004)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("foo.corp.example agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	gotAgent, gotTenant, err := model.AuthenticatePackageAgent(ctx, serial)
	require.Error(t, err)
	require.Empty(t, gotAgent)
	require.Zero(t, gotTenant)
}

func TestAuthenticatePackageAgentPrefersEnabledFullNameOverShortName(t *testing.T) {
	ctx, client, model, tenant, site := newPackageAgentFixture(t)
	tenantTwo := client.Tenant.Create().SetDescription("Tenant 2").SaveX(ctx)
	siteTwo := client.Site.Create().SetDescription("Site 2").SetTenantID(tenantTwo.ID).SaveX(ctx)

	fullOwner := uuid.NewString()
	client.Agent.Create().SetID(fullOwner).SetHostname("foo.corp.example").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(ctx)
	client.Agent.Create().SetID(uuid.NewString()).SetHostname("foo").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(siteTwo.ID).SaveX(ctx)

	const serial = int64(1005)
	client.Certificate.Create().SetID(serial).SetType(certificate.TypeAgent).
		SetDescription("foo.corp.example agent certificate").
		SetExpiry(time.Now().Add(24 * time.Hour)).SaveX(ctx)

	gotAgent, gotTenant, err := model.AuthenticatePackageAgent(ctx, serial)
	require.NoError(t, err)
	require.Equal(t, fullOwner, gotAgent)
	require.Equal(t, tenant.ID, gotTenant)
}
