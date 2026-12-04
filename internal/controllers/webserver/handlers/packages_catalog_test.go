package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// agentPortalPackages returns the package IDs the portal API offers to the certificate agent.
func (f *downloadMatrixFixture) agentPortalPackages(t *testing.T) map[string]bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{f.agentCert}}
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	require.NoError(t, f.handler.APIGetPackages(c))
	var packages []struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &packages))
	ids := map[string]bool{}
	for _, pkg := range packages {
		ids[pkg.ID] = true
	}
	return ids
}

func TestPackages_PortalAudienceFiltersAPIAndDownloadPerAgent(t *testing.T) {
	f := newDownloadMatrixFixture(t, "package-portal-audience")
	ctx := t.Context()
	self := f.agentID(t)
	otherAgent := f.model.Client.Agent.Create().SetID(uuid.NewString()).SetHostname("OTHER").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(f.model.Client.Site.Query().OnlyX(ctx).ID).SaveX(ctx)

	set := func(pkgID uuid.UUID, audience models.PackageAudience) {
		_, err := f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkgID, audience)
		require.NoError(t, err)
	}
	all := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, "PORTAL_ALL")
	set(all.ID, models.PackageAudience{All: true})
	selected := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, "PORTAL_SELECTED")
	set(selected.ID, models.PackageAudience{RecipientIDs: []string{self}})
	foreign := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, "PORTAL_FOREIGN")
	set(foreign.ID, models.PackageAudience{RecipientIDs: []string{otherAgent.ID}})
	none := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, "PORTAL_NONE")
	disabled := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, false, "PORTAL_DISABLED")
	set(disabled.ID, models.PackageAudience{All: true})
	profileOnly := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, "PROFILE_ONLY")
	f.assign(t, profileOnly)

	t.Run("API lists only what the portal offers to this agent", func(t *testing.T) {
		ids := f.agentPortalPackages(t)
		assert.True(t, ids[all.ID.String()], "audience all")
		assert.True(t, ids[selected.ID.String()], "agent is a recipient")
		assert.False(t, ids[foreign.ID.String()], "agent is not a recipient")
		assert.False(t, ids[none.ID.String()], "no audience decision means nobody")
		assert.False(t, ids[disabled.ID.String()], "disabled packages are never offered")
		assert.False(t, ids[profileOnly.ID.String()], "profile assignment does not add a package to the portal")
	})

	t.Run("download follows the portal audience", func(t *testing.T) {
		code, body, _ := f.download(t, all.ID, true, true)
		assert.Equal(t, http.StatusOK, code)
		assert.Equal(t, "PORTAL_ALL", body)
		code, _, _ = f.download(t, selected.ID, true, true)
		assert.Equal(t, http.StatusOK, code)
		code, _, _ = f.download(t, foreign.ID, true, true)
		assert.Equal(t, http.StatusForbidden, code)
		code, _, _ = f.download(t, none.ID, true, true)
		assert.Equal(t, http.StatusForbidden, code)
		code, _, _ = f.download(t, disabled.ID, true, true)
		assert.Equal(t, http.StatusNotFound, code)
	})

	t.Run("profile channel still downloads without a portal audience", func(t *testing.T) {
		code, body, _ := f.download(t, profileOnly.ID, true, true)
		assert.Equal(t, http.StatusOK, code)
		assert.Equal(t, "PROFILE_ONLY", body)
	})

	t.Run("console session still lists the whole tenant catalog", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
		h := *f.handler
		req = withPackageSession(t, &h, f.model, req)
		rec := httptest.NewRecorder()
		require.NoError(t, h.APIGetPackages(echo.New().NewContext(req, rec)))
		assert.Contains(t, rec.Body.String(), none.ID.String())
		assert.Contains(t, rec.Body.String(), foreign.ID.String())
	})
}

type catalogFormFixture struct {
	h      *Handler
	model  *models.Model
	tenant int
	agent  string
	tmpDir string
}

func newCatalogFormFixture(t *testing.T, dbName string) *catalogFormFixture {
	t.Helper()
	client := enttest.Open(t, "sqlite3", "file:"+dbName+"?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { client.Close() })
	tmpDir := t.TempDir()
	tenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())
	site := client.Site.Create().SetDescription("DefaultSite").SetIsDefault(true).SetTenantID(tenant.ID).SaveX(t.Context())
	client.Settings.Create().SetTenant(tenant).SaveX(t.Context())
	client.Settings.Create().SaveX(t.Context())
	a := client.Agent.Create().SetID(uuid.NewString()).SetHostname("FORM-AGENT").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(site.ID).SaveX(t.Context())
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "latest.json"), []byte(`{"version":"1.0.0"}`), 0o644))
	model := &models.Model{Client: client}
	return &catalogFormFixture{
		h:      &Handler{Model: model, DownloadDir: filepath.Join(tmpDir, "downloads"), ServerReleasesFolder: tmpDir},
		model:  model,
		tenant: tenant.ID,
		agent:  a.ID,
		tmpDir: tmpDir,
	}
}

func (f *catalogFormFixture) post(t *testing.T, path string, form url.Values, call func(echo.Context) error, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	c.Set("csrf", "test-csrf")
	if len(params) > 0 {
		c.SetParamNames("id")
		c.SetParamValues(params[0])
	}
	require.NoError(t, call(c))
	return rec
}

func TestPackages_SaveRequiresAudienceAndValidSpec(t *testing.T) {
	f := newCatalogFormFixture(t, "package-catalog-save")
	base := func() url.Values {
		return url.Values{
			"name": {"Catalog item"}, "package_type": {"msi"}, "source_type": {"https"},
			"source_url": {"https://example.com/app.msi"}, "execution_context": {"system"}, "enabled": {"true"},
			"self_service_scope": {"all"},
		}
	}
	count := func() int { return f.model.Client.SelfServicePackage.Query().CountX(t.Context()) }

	rejected := []struct {
		name    string
		mutate  func(url.Values)
		message string
	}{
		{"missing audience decision", func(v url.Values) { v.Del("self_service_scope") }, "Choose who can see this package"},
		{"unknown audience value", func(v url.Values) { v.Set("self_service_scope", "everyone") }, "Choose who can see this package"},
		{"selected without agents", func(v url.Values) { v.Set("self_service_scope", "selected") }, "Select at least one agent"},
		{"selected with unknown agent", func(v url.Values) {
			v.Set("self_service_scope", "selected")
			v.Set("recipients", uuid.NewString())
		}, "not available in this organization"},
		{"winget without id", func(v url.Values) { v.Set("package_type", "winget"); v.Set("source_url", "") }, "Winget ID is required"},
		{"winget with a url instead of an id", func(v url.Values) { v.Set("package_type", "winget"); v.Set("source_url", "https://example.com/x") }, "Winget ID is not valid"},
		{"winget upload", func(v url.Values) { v.Set("package_type", "winget"); v.Set("source_type", "upload") }, "cannot be uploaded"},
		{"exe from https", func(v url.Values) { v.Set("package_type", "exe") }, "EXE packages must be uploaded"},
		{"msi with a plain http url", func(v url.Values) { v.Set("source_url", "http://example.com/app.msi") }, "https:// source URL"},
		{"zip https without url", func(v url.Values) { v.Set("package_type", "zip"); v.Set("source_url", "") }, "https:// source URL"},
		{"msi upload without file", func(v url.Values) { v.Set("source_type", "upload") }, "Please select a file to upload"},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			form := base()
			tc.mutate(form)
			rec := f.post(t, "/packages/new", form, f.h.SavePackage)
			assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
			assert.Equal(t, "#new-package-error", rec.Header().Get("HX-Retarget"))
			assert.Contains(t, rec.Body.String(), tc.message)
			assert.Zero(t, count(), "nothing may be stored")
		})
	}

	t.Run("stores each valid audience", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			set  func(url.Values)
			all  bool
			ids  int
		}{
			{"all", func(v url.Values) {}, true, 0},
			{"selected", func(v url.Values) { v.Set("self_service_scope", "selected"); v.Set("recipients", f.agent) }, false, 1},
			{"none", func(v url.Values) { v.Set("self_service_scope", "none"); v.Set("recipients", f.agent) }, false, 0},
		} {
			form := base()
			form.Set("name", "Item "+tc.name)
			tc.set(form)
			rec := f.post(t, "/packages/new", form, f.h.SavePackage)
			require.Empty(t, rec.Header().Get("X-Package-Validation"), tc.name)
			require.NotEmpty(t, rec.Header().Get("HX-Redirect"), tc.name)
			pkg := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.Name("Item " + tc.name)).WithRecipients().OnlyX(t.Context())
			assert.Equal(t, tc.all, pkg.SelfServiceAll, tc.name)
			assert.Len(t, pkg.Edges.Recipients, tc.ids, tc.name)
		}
	})

	t.Run("winget stores the id and update keeps the audience decision explicit", func(t *testing.T) {
		form := base()
		form.Set("name", "Winget item")
		form.Set("package_type", "winget")
		form.Set("source_url", "Mozilla.Firefox")
		form.Set("self_service_scope", "selected")
		form.Set("recipients", f.agent)
		rec := f.post(t, "/packages/new", form, f.h.SavePackage)
		require.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
		pkg := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.Name("Winget item")).OnlyX(t.Context())
		assert.Equal(t, "Mozilla.Firefox", pkg.SourceURL)

		form.Del("self_service_scope")
		rec = f.post(t, "/packages/edit/"+pkg.ID.String(), form, f.h.UpdatePackage, pkg.ID.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Contains(t, rec.Body.String(), "Choose who can see this package")

		form.Set("self_service_scope", "none")
		rec = f.post(t, "/packages/edit/"+pkg.ID.String(), form, f.h.UpdatePackage, pkg.ID.String())
		require.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
		updated := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(pkg.ID)).WithRecipients().OnlyX(t.Context())
		assert.False(t, updated.SelfServiceAll)
		assert.Empty(t, updated.Edges.Recipients, "switching to nobody clears the recipients")
	})
}

func TestPackages_SetPackageSelfService(t *testing.T) {
	f := newCatalogFormFixture(t, "package-catalog-audience")
	pkg, err := f.model.CreateSelfServicePackageForTenant(t.Context(), f.tenant, "Audience item", "", "General", "1.0",
		selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/a.msi", "", "",
		selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	path := "/software/packages/" + pkg.ID.String() + "/self-service"
	current := func() (bool, int) {
		p := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(pkg.ID)).WithRecipients().OnlyX(t.Context())
		return p.SelfServiceAll, len(p.Edges.Recipients)
	}

	rec := f.post(t, path, url.Values{}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Equal(t, "#self-service-error-"+pkg.ID.String(), rec.Header().Get("HX-Retarget"))

	rec = f.post(t, path, url.Values{"self_service_scope": {"selected"}}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Contains(t, rec.Body.String(), "Select at least one agent")

	rec = f.post(t, path, url.Values{"self_service_scope": {"selected"}, "recipients": {uuid.NewString()}}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Contains(t, rec.Body.String(), "not available in this organization")
	all, n := current()
	assert.False(t, all)
	assert.Zero(t, n)

	rec = f.post(t, path, url.Values{"self_service_scope": {"selected"}, "recipients": {f.agent}}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Empty(t, rec.Header().Get("X-Package-Validation"))
	assert.NotEmpty(t, rec.Header().Get("HX-Redirect"))
	all, n = current()
	assert.False(t, all)
	assert.Equal(t, 1, n)

	f.post(t, path, url.Values{"self_service_scope": {"all"}, "recipients": {f.agent}}, f.h.SetPackageSelfService, pkg.ID.String())
	all, n = current()
	assert.True(t, all)
	assert.Zero(t, n)

	f.post(t, path, url.Values{"self_service_scope": {"none"}}, f.h.SetPackageSelfService, pkg.ID.String())
	all, n = current()
	assert.False(t, all)
	assert.Zero(t, n)

	rec = f.post(t, "/software/packages/"+uuid.NewString()+"/self-service", url.Values{"self_service_scope": {"all"}}, f.h.SetPackageSelfService, uuid.NewString())
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
}
