package handlers

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/open-uem/ent"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// postMultipart posts form fields plus an optional "file" part to a handler.
func (f *catalogFormFixture) postMultipart(t *testing.T, path string, form url.Values, filename string, call func(echo.Context) error, params ...string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, vs := range form {
		for _, v := range vs {
			require.NoError(t, w.WriteField(k, v))
		}
	}
	if filename != "" {
		part, err := w.CreateFormFile("file", filename)
		require.NoError(t, err)
		_, err = part.Write([]byte("MZ-test-installer"))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	req := httptest.NewRequest(http.MethodPost, path, &body).WithContext(initLocalesForTest(t))
	req.Header.Set(echo.HeaderContentType, w.FormDataContentType())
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

func (f *catalogFormFixture) newPackage(t *testing.T, tenantID int, name string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL string) *ent.SelfServicePackage {
	t.Helper()
	pkg, err := f.model.CreateSelfServicePackageForTenant(t.Context(), tenantID, name, "", "General", "1.0",
		pkgType, sourceType, sourceURL, "", strings.Repeat("a", 64), selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	return pkg
}

// B-04: an uploaded EXE can only be offered once a profile carries its exe_install task.
func TestPackages_UploadedEXEAudienceNeedsProfile(t *testing.T) {
	f := newCatalogFormFixture(t, "package-rules-exe")
	count := func() int { return f.model.Client.SelfServicePackage.Query().CountX(t.Context()) }

	t.Run("creating an EXE with an audience is rejected before anything is stored", func(t *testing.T) {
		for _, scope := range []string{"all", "selected"} {
			form := url.Values{
				"name": {"Setup " + scope}, "package_type": {"exe"}, "source_type": {"upload"},
				"execution_context": {"system"}, "enabled": {"true"}, "self_service_scope": {scope},
				"recipients": {f.agent},
			}
			rec := f.postMultipart(t, "/packages/new", form, "setup.exe", f.h.SavePackage)
			assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"), scope)
			body := rec.Body.String()
			assert.Contains(t, body, "delivered through a profile", scope)
			// The package has no row yet: the instruction must be doable from the create form.
			assert.Contains(t, body, "Save this package with audience &#39;Nobody&#39; first", scope)
			assert.NotContains(t, body, "row", scope)
			assert.NotContains(t, body, "Assign to profile", scope)
			assert.NotContains(t, body, "Go to Profiles", scope, "leaving the create form would lose the upload")
			assert.Zero(t, count(), "nothing may be stored")
		}
	})

	t.Run("an EXE without audience can be created, and still cannot be offered", func(t *testing.T) {
		form := url.Values{
			"name": {"Setup none"}, "package_type": {"exe"}, "source_type": {"upload"},
			"execution_context": {"system"}, "enabled": {"true"}, "self_service_scope": {"none"},
		}
		rec := f.postMultipart(t, "/packages/new", form, "setup.exe", f.h.SavePackage)
		require.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
		pkg := f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.Name("Setup none")).OnlyX(t.Context())
		path := "/software/packages/" + pkg.ID.String() + "/self-service"

		rec = f.post(t, path, url.Values{"self_service_scope": {"all"}}, f.h.SetPackageSelfService, pkg.ID.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Contains(t, rec.Body.String(), "delivered through a profile")
		assert.Contains(t, rec.Body.String(), "on this package&#39;s row", "an existing package does have a row")
		assert.Contains(t, rec.Body.String(), ">Go to Profiles</a>")
		assert.False(t, f.model.Client.SelfServicePackage.GetX(t.Context(), pkg.ID).SelfServiceAll)

		// Same through the edit form (the update path used to skip the check).
		edit := url.Values{
			"name": {"Setup none"}, "package_type": {"exe"}, "source_type": {"upload"},
			"execution_context": {"system"}, "enabled": {"true"}, "self_service_scope": {"all"},
		}
		rec = f.post(t, "/packages/edit/"+pkg.ID.String(), edit, f.h.UpdatePackage, pkg.ID.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Contains(t, rec.Body.String(), "delivered through a profile")
		assert.False(t, f.model.Client.SelfServicePackage.GetX(t.Context(), pkg.ID).SelfServiceAll)

		profile := f.model.Client.Profile.Create().SetName("EXE profile").SetApplyToAll(true).AddTenantIDs(f.tenant).SaveX(t.Context())
		f.model.Client.Task.Create().SetName("exe").SetProfileID(profile.ID).SetAgentType("windows").SetOrder(1).
			SetSelfServicePackageID(pkg.ID).SetType("exe_install").SaveX(t.Context())

		rec = f.post(t, path, url.Values{"self_service_scope": {"all"}}, f.h.SetPackageSelfService, pkg.ID.String())
		assert.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
		assert.True(t, f.model.Client.SelfServicePackage.GetX(t.Context(), pkg.ID).SelfServiceAll)
	})
}

// B-04 (read side): a portal-offered EXE without a profile is neither listed nor downloadable.
func TestPackages_PortalNeverOffersEXEWithoutProfile(t *testing.T) {
	f := newDownloadMatrixFixture(t, "package-rules-exe-portal")
	ctx := t.Context()
	pkg := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeExe, true, "EXE_BYPASS")
	// Written straight to the database, as a legacy or hand-edited row would be.
	f.model.Client.SelfServicePackage.UpdateOneID(pkg.ID).SetSelfServiceAll(true).ExecX(ctx)

	assert.False(t, f.agentPortalPackages(t)[pkg.ID.String()], "no profile: not listed")
	code, _, _ := f.download(t, pkg.ID, true, true)
	assert.Equal(t, http.StatusNotFound, code, "no profile: not downloadable through the portal channel")

	f.assign(t, pkg)
	assert.True(t, f.agentPortalPackages(t)[pkg.ID.String()], "with exe_install profile: listed")
	code, body, _ := f.download(t, pkg.ID, true, true)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "EXE_BYPASS", body)
}

// B-06: the global scope has no agents, so all/selected are refused with a message.
func TestPackages_AudienceRejectedForGlobalScope(t *testing.T) {
	f := newCatalogFormFixture(t, "package-rules-global")
	global := f.newPackage(t, -1, "Global MSI", selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/g.msi")
	const message = "Select a tenant first"

	for _, scope := range []string{"all", "selected"} {
		form := url.Values{"self_service_scope": {scope}, "recipients": {f.agent}}
		rec := f.post(t, "/admin/software/packages/"+global.ID.String()+"/self-service", form, f.h.SetPackageSelfService, global.ID.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"), scope)
		assert.Contains(t, rec.Body.String(), message, scope)
	}

	create := url.Values{
		"name": {"Global new"}, "package_type": {"msi"}, "source_type": {"https"},
		"source_url": {"https://example.com/n.msi"}, "execution_context": {"system"}, "enabled": {"true"},
		"self_service_scope": {"all"},
	}
	rec := f.post(t, "/admin/packages/new", create, f.h.SavePackage)
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, rec.Body.String(), message)
	assert.Zero(t, f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.Name("Global new")).CountX(t.Context()))

	rec = f.post(t, "/admin/packages/edit/"+global.ID.String(), create, f.h.UpdatePackage, global.ID.String())
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, rec.Body.String(), message)

	// "none" stays valid for a global package.
	rec = f.post(t, "/admin/software/packages/"+global.ID.String()+"/self-service", url.Values{"self_service_scope": {"none"}}, f.h.SetPackageSelfService, global.ID.String())
	assert.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
	assert.False(t, f.model.Client.SelfServicePackage.GetX(t.Context(), global.ID).SelfServiceAll)
}

// B-09: ZIP/script packages cannot be assigned to a profile, so "nobody" is refused on every path.
func TestPackages_ZIPNeedsAudience(t *testing.T) {
	f := newCatalogFormFixture(t, "package-rules-zip")
	zipForm := func(scope string) url.Values {
		return url.Values{
			"name": {"Script"}, "package_type": {"zip"}, "source_type": {"https"},
			"source_url": {"https://example.com/s.zip"}, "execution_context": {"system"}, "enabled": {"true"},
			"self_service_scope": {scope}, "recipients": {f.agent},
		}
	}
	const message = "ZIP/script packages cannot be assigned to a profile"

	rec := f.post(t, "/packages/new", zipForm("none"), f.h.SavePackage)
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, rec.Body.String(), message)
	assert.Zero(t, f.model.Client.SelfServicePackage.Query().CountX(t.Context()))

	rec = f.post(t, "/packages/new", zipForm("selected"), f.h.SavePackage)
	require.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
	pkg := f.model.Client.SelfServicePackage.Query().OnlyX(t.Context())

	rec = f.post(t, "/packages/edit/"+pkg.ID.String(), zipForm("none"), f.h.UpdatePackage, pkg.ID.String())
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, rec.Body.String(), message)

	rec = f.post(t, "/software/packages/"+pkg.ID.String()+"/self-service", url.Values{"self_service_scope": {"none"}}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, rec.Body.String(), message)
	got := f.model.Client.SelfServicePackage.Query().WithRecipients().OnlyX(t.Context())
	assert.Len(t, got.Edges.Recipients, 1, "the refused change leaves the audience untouched")

	rec = f.post(t, "/software/packages/"+pkg.ID.String()+"/self-service", url.Values{"self_service_scope": {"all"}}, f.h.SetPackageSelfService, pkg.ID.String())
	assert.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
}

type natsRecorder struct {
	mu   sync.Mutex
	msgs []SelfServiceNotification
}

func (r *natsRecorder) actions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.msgs))
	for _, m := range r.msgs {
		out = append(out, m.Action+":"+m.PackageID)
	}
	return out
}

// startEmbeddedNATS returns a connection plus a recorder of agent.selfservice.update messages.
func startEmbeddedNATS(t *testing.T) (*nats.Conn, *natsRecorder) {
	t.Helper()
	srv, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	require.NoError(t, err)
	go srv.Start()
	require.True(t, srv.ReadyForConnections(10*time.Second))
	t.Cleanup(srv.Shutdown)

	nc, err := nats.Connect(srv.ClientURL())
	require.NoError(t, err)
	t.Cleanup(nc.Close)

	rec := &natsRecorder{}
	_, err = nc.Subscribe("agent.selfservice.update", func(m *nats.Msg) {
		var n SelfServiceNotification
		if err := json.Unmarshal(m.Data, &n); err == nil {
			rec.mu.Lock()
			rec.msgs = append(rec.msgs, n)
			rec.mu.Unlock()
		}
	})
	require.NoError(t, err)
	require.NoError(t, nc.Flush())
	return nc, rec
}

// B-07: every catalog change that can alter what an agent sees tells the agents to refresh.
func TestPackages_EveryCatalogChangeNotifiesAgents(t *testing.T) {
	f := newCatalogFormFixture(t, "package-rules-notify")
	nc, rec := startEmbeddedNATS(t)
	f.h.NATSConnection = nc

	waitFor := func(want string) {
		t.Helper()
		require.Eventually(t, func() bool {
			require.NoError(t, nc.Flush())
			for _, a := range rec.actions() {
				if a == want {
					return true
				}
			}
			return false
		}, 3*time.Second, 20*time.Millisecond, "want %s, got %v", want, rec.actions())
	}

	// create
	form := url.Values{
		"name": {"Notify"}, "package_type": {"msi"}, "source_type": {"https"},
		"source_url": {"https://example.com/n.msi"}, "execution_context": {"system"}, "enabled": {"true"},
		"self_service_scope": {"all"},
	}
	out := f.post(t, "/packages/new", form, f.h.SavePackage)
	require.Empty(t, out.Header().Get("X-Package-Validation"), out.Body.String())
	pkg := f.model.Client.SelfServicePackage.Query().OnlyX(t.Context())
	waitFor("create:" + pkg.ID.String())

	// audience change
	f.post(t, "/software/packages/"+pkg.ID.String()+"/self-service", url.Values{"self_service_scope": {"none"}}, f.h.SetPackageSelfService, pkg.ID.String())
	waitFor("update:" + pkg.ID.String())

	// assign to profile
	before := len(rec.actions())
	profile := f.model.Client.Profile.Create().SetName("P").SetApplyToAll(true).AddTenantIDs(f.tenant).SaveX(t.Context())
	out = f.post(t, "/software/packages/"+pkg.ID.String()+"/assign", url.Values{"profile_id": {strconv.Itoa(profile.ID)}}, f.h.AssignPackage, pkg.ID.String())
	require.Empty(t, out.Header().Get("X-Package-Validation"), out.Body.String())
	require.Eventually(t, func() bool { require.NoError(t, nc.Flush()); return len(rec.actions()) > before }, 3*time.Second, 20*time.Millisecond, "AssignPackage must notify")

	// delete (a package assigned to a profile is protected, so remove the task first)
	f.model.Client.Task.Delete().ExecX(t.Context())
	out = f.post(t, "/software/packages/delete/"+pkg.ID.String(), url.Values{}, f.h.DeletePackage, pkg.ID.String())
	require.Empty(t, out.Header().Get("X-Package-Validation"), out.Body.String())
	waitFor("delete:" + pkg.ID.String())
	assert.Zero(t, f.model.Client.SelfServicePackage.Query().CountX(t.Context()))

	// a failed delete must not notify
	before = len(rec.actions())
	f.post(t, "/software/packages/delete/"+uuid.NewString(), url.Values{}, f.h.DeletePackage, uuid.NewString())
	require.NoError(t, nc.Flush())
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, rec.actions(), before, "a rejected delete sends nothing")
}

// B-01: the portal list and the download endpoint agree in both directions, and never cross a tenant.
func TestPackages_CatalogAndDownloadAgreeWithoutCrossTenantLeak(t *testing.T) {
	f := newDownloadMatrixFixture(t, "package-rules-bidirectional")
	ctx := t.Context()
	self := f.agentID(t)
	otherAgent := f.model.Client.Agent.Create().SetID(uuid.NewString()).SetHostname("OTHER").SetOs("windows").
		SetAgentStatus(agent.AgentStatusEnabled).AddSiteIDs(f.model.Client.Site.Query().OnlyX(ctx).ID).SaveX(ctx)

	set := func(pkg *ent.SelfServicePackage, tenant int, a models.PackageAudience) {
		_, err := f.model.SetSelfServicePackageAudience(ctx, tenant, pkg.ID, a)
		require.NoError(t, err)
	}
	var tenantA []*ent.SelfServicePackage
	add := func(marker string, a *models.PackageAudience) {
		pkg := f.addPackage(t, f.tenantA, selfservicepackage.PackageTypeMsi, true, marker)
		if a != nil {
			set(pkg, f.tenantA, *a)
		}
		tenantA = append(tenantA, pkg)
	}
	add("ALL", &models.PackageAudience{All: true})
	add("MINE", &models.PackageAudience{RecipientIDs: []string{self}})
	add("THEIRS", &models.PackageAudience{RecipientIDs: []string{otherAgent.ID}})
	add("NOBODY", nil)

	// A package of another tenant offered to "all" must stay invisible to this tenant's agent.
	foreign := f.addPackage(t, f.tenantB, selfservicepackage.PackageTypeMsi, true, "FOREIGN_TENANT")
	set(foreign, f.tenantB, models.PackageAudience{All: true})

	listed := f.agentPortalPackages(t)
	for _, pkg := range tenantA {
		code, _, _ := f.download(t, pkg.ID, true, true)
		if listed[pkg.ID.String()] {
			assert.Equal(t, http.StatusOK, code, "%s is listed, so it must download", pkg.Name)
		} else {
			assert.NotEqual(t, http.StatusOK, code, "%s is not listed, so it must not download", pkg.Name)
		}
	}
	assert.True(t, listed[tenantA[0].ID.String()])
	assert.True(t, listed[tenantA[1].ID.String()])
	assert.False(t, listed[tenantA[2].ID.String()])
	assert.False(t, listed[tenantA[3].ID.String()])

	assert.False(t, listed[foreign.ID.String()], "cross-tenant package is not listed")
	code, body, _ := f.download(t, foreign.ID, true, true)
	assert.Equal(t, http.StatusNotFound, code, "cross-tenant package is not downloadable")
	assert.NotContains(t, body, "FOREIGN_TENANT")
}
