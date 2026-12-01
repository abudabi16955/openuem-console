package models

import (
	"strconv"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/openuem-console/internal/views/partials"
	"github.com/stretchr/testify/require"
)

func TestProfilesListVisibilityByTenantAndSite(t *testing.T) {
	ctx := t.Context()
	client := enttest.Open(t, "sqlite3", "file:profiles-scope?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := &Model{Client: client}

	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	siteA := client.Site.Create().SetDescription("Site A").SetTenantID(tenant.ID).SaveX(ctx)
	siteB := client.Site.Create().SetDescription("Site B").SetTenantID(tenant.ID).SaveX(ctx)

	client.Profile.Create().SetName("global").SaveX(ctx)
	client.Profile.Create().SetName("tenant-wide").AddTenantIDs(tenant.ID).SaveX(ctx)
	client.Profile.Create().SetName("site-a").AddTenantIDs(tenant.ID).AddSiteIDs(siteA.ID).SaveX(ctx)
	client.Profile.Create().SetName("site-b").AddTenantIDs(tenant.ID).AddSiteIDs(siteB.ID).SaveX(ctx)

	page := func(tenantID, siteID int) ([]string, int) {
		info := &partials.CommonInfo{TenantID: strconv.Itoa(tenantID), SiteID: strconv.Itoa(siteID)}
		p := partials.NewPaginationAndSort(50)
		profiles, err := model.GetProfilesByPage(p, info)
		require.NoError(t, err)
		count, err := model.CountAllProfiles(info)
		require.NoError(t, err)
		names := make([]string, 0, len(profiles))
		for _, profile := range profiles {
			names = append(names, profile.Name)
		}
		return names, count
	}

	names, count := page(tenant.ID, -1)
	require.ElementsMatch(t, []string{"tenant-wide", "site-a", "site-b"}, names)
	require.Equal(t, 3, count)

	names, count = page(tenant.ID, siteA.ID)
	require.ElementsMatch(t, []string{"tenant-wide", "site-a"}, names)
	require.Equal(t, 2, count)

	names, count = page(-1, -1)
	require.ElementsMatch(t, []string{"global"}, names)
	require.Equal(t, 1, count)
}
