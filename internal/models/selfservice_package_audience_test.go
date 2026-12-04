package models

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/stretchr/testify/require"
)

func TestPackageVisibleToAgentRule(t *testing.T) {
	const self, other = "agent-self", "agent-other"
	cases := []struct {
		name       string
		enabled    bool
		all        bool
		recipients []string
		want       bool
	}{
		{"whole tenant", true, true, nil, true},
		{"selected and member", true, false, []string{self, other}, true},
		{"selected and not a member", true, false, []string{other}, false},
		{"nobody", true, false, nil, false},
		{"disabled whole tenant", false, true, nil, false},
		{"disabled member", false, false, []string{self}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, PackageVisibleToAgent(tc.enabled, tc.all, tc.recipients, self))
		})
	}
}

func TestParsePackageAudience(t *testing.T) {
	a, err := ParsePackageAudience("all", []string{"x"})
	require.NoError(t, err)
	require.True(t, a.All)
	require.Empty(t, a.RecipientIDs, "all drops recipients")
	require.Equal(t, PackageAudienceAll, a.Scope())

	a, err = ParsePackageAudience("none", []string{"x"})
	require.NoError(t, err)
	require.Equal(t, PackageAudienceNone, a.Scope())
	require.Empty(t, a.RecipientIDs)

	a, err = ParsePackageAudience("selected", []string{"b", "a", "b", " "})
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, a.RecipientIDs)
	require.Equal(t, PackageAudienceSelected, a.Scope())

	_, err = ParsePackageAudience("selected", []string{"", " "})
	require.ErrorIs(t, err, ErrPackageRecipientsEmpty)
	for _, scope := range []string{"", "everyone", "ALL"} {
		_, err = ParsePackageAudience(scope, nil)
		require.ErrorIs(t, err, ErrPackageAudienceRequired, scope)
	}
}

func TestValidatePackageSpec(t *testing.T) {
	https, upload := selfservicepackage.SourceTypeHTTPS, selfservicepackage.SourceTypeUpload
	cases := []struct {
		name    string
		typ     selfservicepackage.PackageType
		source  selfservicepackage.SourceType
		url     string
		hasFile bool
		want    error
	}{
		{"winget ok", selfservicepackage.PackageTypeWinget, https, "Mozilla.Firefox", false, nil},
		{"winget id with dash", selfservicepackage.PackageTypeWinget, https, "Notepad++.Notepad++", false, nil},
		{"winget missing id", selfservicepackage.PackageTypeWinget, https, "  ", false, ErrPackageWingetIDRequired},
		{"winget url instead of id", selfservicepackage.PackageTypeWinget, https, "https://x/y", false, ErrPackageWingetIDInvalid},
		{"winget with spaces", selfservicepackage.PackageTypeWinget, https, "a b", false, ErrPackageWingetIDInvalid},
		{"winget upload", selfservicepackage.PackageTypeWinget, upload, "Mozilla.Firefox", true, ErrPackageWingetNoUpload},
		{"exe upload ok", selfservicepackage.PackageTypeExe, upload, "", true, nil},
		{"exe upload no file", selfservicepackage.PackageTypeExe, upload, "", false, ErrPackageUploadFileMissing},
		{"exe https", selfservicepackage.PackageTypeExe, https, "https://example.com/a.exe", false, ErrPackageEXEUploadOnly},
		{"msi https ok", selfservicepackage.PackageTypeMsi, https, "https://example.com/a.msi", false, nil},
		{"msi http", selfservicepackage.PackageTypeMsi, https, "http://example.com/a.msi", false, ErrPackageHTTPSURLRequired},
		{"msi empty url", selfservicepackage.PackageTypeMsi, https, "", false, ErrPackageHTTPSURLRequired},
		{"msi upload ok", selfservicepackage.PackageTypeMsi, upload, "", true, nil},
		{"msi upload no file", selfservicepackage.PackageTypeMsi, upload, "", false, ErrPackageUploadFileMissing},
		{"zip https ok", selfservicepackage.PackageTypeZip, https, "https://example.com/a.zip", false, nil},
		{"zip https no url", selfservicepackage.PackageTypeZip, https, "", false, ErrPackageHTTPSURLRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePackageSpec(tc.typ, tc.source, tc.url, tc.hasFile)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
}

type audienceFixture struct {
	model    *Model
	tenantA  int
	tenantB  int
	agentA1  *ent.Agent
	agentA2  *ent.Agent
	agentB   *ent.Agent
	disabled *ent.Agent
}

func newAudienceFixture(t *testing.T, name string) *audienceFixture {
	t.Helper()
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:"+name+"?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { client.Close() })
	tA := client.Tenant.Create().SetDescription("A").SaveX(ctx)
	tB := client.Tenant.Create().SetDescription("B").SaveX(ctx)
	sA := client.Site.Create().SetDescription("SA").SetTenantID(tA.ID).SaveX(ctx)
	sB := client.Site.Create().SetDescription("SB").SetTenantID(tB.ID).SaveX(ctx)
	mk := func(host string, siteID int, status agent.AgentStatus) *ent.Agent {
		return client.Agent.Create().SetID(uuid.NewString()).SetHostname(host).SetOs("windows").SetAgentStatus(status).AddSiteIDs(siteID).SaveX(ctx)
	}
	return &audienceFixture{
		model:    &Model{Client: client},
		tenantA:  tA.ID,
		tenantB:  tB.ID,
		agentA1:  mk("A1", sA.ID, agent.AgentStatusEnabled),
		agentA2:  mk("A2", sA.ID, agent.AgentStatusEnabled),
		agentB:   mk("B1", sB.ID, agent.AgentStatusEnabled),
		disabled: mk("A-OFF", sA.ID, agent.AgentStatusDisabled),
	}
}

func (f *audienceFixture) create(t *testing.T, tenantID int, name string, enabled bool, audience ...PackageAudience) *ent.SelfServicePackage {
	t.Helper()
	pkg, err := f.model.CreateSelfServicePackageForTenant(context.Background(), tenantID, name, "", "General", "1.0",
		selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/"+name+".msi", "", "",
		selfservicepackage.ExecutionContextSystem, "", "", enabled, audience...)
	require.NoError(t, err)
	return pkg
}

func TestPortalVisibilityPerAgent(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-visibility")
	all := f.create(t, f.tenantA, "all", true, PackageAudience{All: true})
	selected := f.create(t, f.tenantA, "selected", true, PackageAudience{RecipientIDs: []string{f.agentA1.ID}})
	nobody := f.create(t, f.tenantA, "nobody", true)
	off := f.create(t, f.tenantA, "off", false, PackageAudience{All: true})
	foreign := f.create(t, f.tenantB, "foreign", true, PackageAudience{All: true})

	names := func(agentID string, tenantID int) []string {
		pkgs, err := f.model.PortalPackagesForAgent(ctx, tenantID, agentID)
		require.NoError(t, err)
		out := []string{}
		for _, p := range pkgs {
			out = append(out, p.Name)
		}
		return out
	}
	require.Equal(t, []string{"all", "selected"}, names(f.agentA1.ID, f.tenantA), "recipient sees whole-tenant and selected")
	require.Equal(t, []string{"all"}, names(f.agentA2.ID, f.tenantA), "non-recipient sees only the whole-tenant package")
	require.Equal(t, []string{"foreign"}, names(f.agentB.ID, f.tenantB))

	can := func(tenantID int, agentID string, pkg *ent.SelfServicePackage) bool {
		return f.model.AgentCanAccessPortalPackage(ctx, tenantID, agentID, pkg.ID)
	}
	require.True(t, can(f.tenantA, f.agentA1.ID, all))
	require.True(t, can(f.tenantA, f.agentA1.ID, selected))
	require.False(t, can(f.tenantA, f.agentA2.ID, selected))
	require.False(t, can(f.tenantA, f.agentA1.ID, nobody))
	require.False(t, can(f.tenantA, f.agentA1.ID, off))
	require.False(t, can(f.tenantA, f.agentA1.ID, foreign), "other tenant package is never reachable")
}

func TestSetSelfServicePackageAudienceRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-roundtrip")
	pkg := f.create(t, f.tenantA, "pkg", true, PackageAudience{RecipientIDs: []string{f.agentA1.ID}})

	load := func() *ent.SelfServicePackage {
		p, err := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(pkg.ID)).WithRecipients().Only(ctx)
		require.NoError(t, err)
		return p
	}
	require.Equal(t, []string{f.agentA1.ID}, PackageRecipientIDs(load()))

	_, err := f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{RecipientIDs: []string{f.agentA2.ID}})
	require.NoError(t, err)
	require.Equal(t, []string{f.agentA2.ID}, PackageRecipientIDs(load()), "recipients are replaced, not merged")

	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{All: true})
	require.NoError(t, err)
	require.True(t, load().SelfServiceAll)
	require.Empty(t, PackageRecipientIDs(load()))

	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{})
	require.NoError(t, err)
	require.False(t, load().SelfServiceAll)

	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{RecipientIDs: []string{f.agentB.ID}})
	require.ErrorIs(t, err, ErrPackageRecipientInvalid, "agent of another tenant")
	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{RecipientIDs: []string{uuid.NewString()}})
	require.ErrorIs(t, err, ErrPackageRecipientInvalid, "unknown agent")
	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantB, pkg.ID, PackageAudience{All: true})
	require.Error(t, err, "a tenant cannot change another tenant's package")
	require.False(t, load().SelfServiceAll)

	candidates, err := f.model.GetPackageRecipientCandidates(ctx, f.tenantA)
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, c := range candidates {
		ids[c.ID] = true
	}
	require.True(t, ids[f.agentA1.ID])
	require.True(t, ids[f.agentA2.ID])
	require.False(t, ids[f.agentB.ID], "other tenant agents are not candidates")
	require.False(t, ids[f.disabled.ID], "disabled agents are not candidates")
}

func TestUpdateKeepsAudienceUnlessGiven(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-update")
	pkg := f.create(t, f.tenantA, "pkg", true, PackageAudience{RecipientIDs: []string{f.agentA1.ID}})
	update := func(audience ...PackageAudience) {
		_, err := f.model.UpdateSelfServicePackageForTenant(ctx, f.tenantA, pkg.ID, "pkg", "", "General", "2.0",
			selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/pkg.msi", "", "",
			selfservicepackage.ExecutionContextSystem, "", "", true, audience...)
		require.NoError(t, err)
	}
	visible := func(agentID string) bool { return f.model.AgentCanAccessPortalPackage(ctx, f.tenantA, agentID, pkg.ID) }

	update()
	require.True(t, visible(f.agentA1.ID), "update without audience keeps it")
	update(PackageAudience{All: true})
	require.True(t, visible(f.agentA2.ID))
	update(PackageAudience{RecipientIDs: []string{f.agentA2.ID}})
	require.True(t, visible(f.agentA2.ID))
	require.False(t, visible(f.agentA1.ID))
}

func TestBackfillSelfServiceAll(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-backfill")
	legacy := f.create(t, f.tenantA, "legacy", true)
	legacyDisabled := f.create(t, f.tenantA, "legacy-off", false)
	selected := f.create(t, f.tenantA, "selected", true, PackageAudience{RecipientIDs: []string{f.agentA1.ID}})
	chosenNone := f.create(t, f.tenantA, "none", true)

	// Simulate rows written before the cutoff, except the one saved after it.
	past := time.Now().Add(-48 * time.Hour)
	for _, p := range []*ent.SelfServicePackage{legacy, legacyDisabled, selected} {
		f.model.Client.SelfServicePackage.UpdateOneID(p.ID).SetUpdatedAt(past).ExecX(ctx)
	}
	cutoff := time.Now().Add(-time.Hour)
	f.model.Client.SelfServicePackage.UpdateOneID(chosenNone.ID).SetUpdatedAt(time.Now()).ExecX(ctx)

	n, err := f.model.BackfillSelfServiceAll(ctx, cutoff)
	require.NoError(t, err)
	require.Equal(t, 1, n, "only the enabled legacy package without audience")

	all := func(p *ent.SelfServicePackage) bool {
		return f.model.Client.SelfServicePackage.GetX(ctx, p.ID).SelfServiceAll
	}
	require.True(t, all(legacy))
	require.False(t, all(legacyDisabled))
	require.False(t, all(selected), "an explicit recipient list is kept")
	require.False(t, all(chosenNone), "a decision made after the cutoff is kept")

	n, err = f.model.BackfillSelfServiceAll(ctx, cutoff)
	require.NoError(t, err)
	require.Zero(t, n, "idempotent")
}
