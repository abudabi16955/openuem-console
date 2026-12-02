package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"
	"github.com/invopop/ctxi18n"
	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/controllers/sessions"
	"github.com/open-uem/openuem-console/internal/icons"
	"github.com/open-uem/openuem-console/internal/models"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func initLocalesForTest(t *testing.T) context.Context {
	t.Helper()
	_ = ctxi18n.LoadWithDefault(locales.Content, "en")
	ctx, _ := ctxi18n.WithLocale(context.Background(), "en")
	return ctx
}

func generateTestCert(t *testing.T) (*x509.Certificate, string) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "agent-test",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	require.NoError(t, err)

	parsedCert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	encoded := base64.StdEncoding.EncodeToString(certDER)
	return parsedCert, encoded
}

func TestPackages_DownloadAuth(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	t.Run("unauthorized without session or cert", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+uuid.New().String(), nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(uuid.New().String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)
	})

	t.Run("denied with TLS peer certificate when CA is not configured", func(t *testing.T) {
		cert, _ := generateTestCert(t)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+uuid.New().String(), nil)
		req.TLS = cryptoTLSStub(cert)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(uuid.New().String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)
	})

	t.Run("denied with forged Client-Cert header", func(t *testing.T) {
		_, encodedCert := generateTestCert(t)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+uuid.New().String(), nil)
		req.Header.Set("Client-Cert", encodedCert)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(uuid.New().String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)
	})
}

func cryptoTLSStub(cert *x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
	}
}

func withPackageSession(t *testing.T, h *Handler, model *models.Model, request *http.Request) *http.Request {
	t.Helper()
	const uid = "package-test-user"
	if _, err := model.GetUserById(uid); err != nil {
		model.Client.User.Create().SetID(uid).SetName("Package Test").SaveX(t.Context())
	}
	manager := scs.New()
	ctx, err := manager.Load(request.Context(), "")
	require.NoError(t, err)
	manager.Put(ctx, "uid", uid)
	h.SessionManager = &sessions.SessionManager{Manager: manager}
	return request.WithContext(ctx)
}

func TestPackages_DownloadPackageContent(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	// Create default tenant for session users
	defaultTenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())

	// Create a dummy package file
	tmpDir := t.TempDir()
	dummyFile := filepath.Join(tmpDir, "installer.msi")
	content := []byte("fake-msi-package-binary-data")
	err := os.WriteFile(dummyFile, content, 0644)
	require.NoError(t, err)

	hasher := sha256.New()
	hasher.Write(content)
	expectedHash := hex.EncodeToString(hasher.Sum(nil))

	// Create package in DB
	pkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Test Package",
		"Description",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		dummyFile,
		expectedHash,
		selfservicepackage.ExecutionContextSystem,
		"/qn",
		"icon",
		true,
	)
	require.NoError(t, err)

	// Request download
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkg.ID.String(), nil)
	req = withPackageSession(t, h, model, req)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues(pkg.ID.String())

	err = h.DownloadPackage(c)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, expectedHash, rec.Header().Get("X-Checksum-SHA256"))
	assert.Equal(t, content, rec.Body.Bytes())
}

func TestPackages_DownloadHTTPSRedirect(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	// Create default tenant for session users
	defaultTenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())

	pkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"HTTPS Package",
		"Description",
		"General",
		"2.0.0",
		selfservicepackage.PackageTypeExe,
		selfservicepackage.SourceTypeHTTPS,
		"https://example.com/downloads/setup.exe",
		"",
		"",
		selfservicepackage.ExecutionContextUser,
		"/silent",
		"icon",
		true,
	)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkg.ID.String(), nil)
	req = withPackageSession(t, h, model, req)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues(pkg.ID.String())

	err = h.DownloadPackage(c)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://example.com/downloads/setup.exe", rec.Header().Get("Location"))
}

func TestPackages_APIGetPackages(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	// Create default tenant for session users
	defaultTenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())

	msiPkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Package 1",
		"Description 1",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/file.msi",
		"hash1",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	exePkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Mozilla Firefox",
		"Firefox Browser",
		"General",
		"120.0",
		selfservicepackage.PackageTypeExe,
		selfservicepackage.SourceTypeUpload,
		"",
		"/firefox.exe",
		"hash_firefox",
		selfservicepackage.ExecutionContextSystem,
		"",
		"firefox",
		true,
	)
	require.NoError(t, err)

	zipPkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Archive Package",
		"ZIP installer",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeZip,
		selfservicepackage.SourceTypeUpload,
		"",
		"/archive.zip",
		"hash_zip",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	wingetPkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"7-Zip",
		"File archiver",
		"General",
		"24.09",
		selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS,
		"7zip.7zip",
		"",
		"",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	_, err = model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Package Disabled",
		"Description 2",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/file2.msi",
		"hash2",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		false,
	)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req = withPackageSession(t, h, model, req)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err = h.APIGetPackages(c)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Package 1")
	assert.Contains(t, rec.Body.String(), "data:image/svg+xml;base64,")
	assert.NotContains(t, rec.Body.String(), "Package Disabled")

	var packages []struct {
		ID          string `json:"id"`
		SourceURL   string `json:"source_url"`
		DownloadURL string `json:"download_url"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &packages))
	packagesByID := make(map[string]struct {
		SourceURL   string
		DownloadURL string
	}, len(packages))
	for _, pkg := range packages {
		packagesByID[pkg.ID] = struct {
			SourceURL   string
			DownloadURL string
		}{pkg.SourceURL, pkg.DownloadURL}
	}

	for _, pkgID := range []string{msiPkg.ID.String(), exePkg.ID.String(), zipPkg.ID.String()} {
		assert.Equal(t, "/api/v1/packages/download/"+pkgID, packagesByID[pkgID].DownloadURL)
	}
	assert.Equal(t, "7zip.7zip", packagesByID[wingetPkg.ID.String()].SourceURL)
	assert.Empty(t, packagesByID[wingetPkg.ID.String()].DownloadURL)
}

func TestPackages_SaveUploadAndValidation(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	tmpDir := t.TempDir()
	model := &models.Model{Client: client}
	defaultTenant, err := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).Save(t.Context())
	require.NoError(t, err)
	_, err = client.Site.Create().SetDescription("DefaultSite").SetIsDefault(true).SetTenantID(defaultTenant.ID).Save(t.Context())
	require.NoError(t, err)

	_, err = client.Settings.Create().SetTenant(defaultTenant).Save(t.Context())
	require.NoError(t, err)

	_, err = client.Settings.Create().Save(t.Context())
	require.NoError(t, err)

	_ = os.WriteFile(filepath.Join(tmpDir, "latest.json"), []byte("{\"version\": \"1.0.0\"}"), 0644)
	h := &Handler{
		Model:                model,
		DownloadDir:          filepath.Join(tmpDir, "downloads"),
		ServerReleasesFolder: tmpDir,
	}

	t.Run("invalid package type", func(t *testing.T) {
		form := url.Values{
			"name":         {"Test"},
			"package_type": {"invalid_type"},
		}
		req := httptest.NewRequest(http.MethodPost, "/packages/new", strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.Set("csrf", "test-csrf")

		err := h.SavePackage(c)
		assert.NoError(t, err)
		assert.Contains(t, rec.Body.String(), "Invalid package type")
		assert.Equal(t, "#new-package-error", rec.Header().Get("HX-Retarget"))
		assert.Equal(t, "innerHTML", rec.Header().Get("HX-Reswap"))
	})

	t.Run("missing package name", func(t *testing.T) {
		form := url.Values{
			"name": {"   "},
		}
		req := httptest.NewRequest(http.MethodPost, "/packages/new", strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.Set("csrf", "test-csrf")

		err := h.SavePackage(c)
		assert.NoError(t, err)
		assert.Contains(t, rec.Body.String(), "Package name is required")
	})

	t.Run("valid https package creation", func(t *testing.T) {
		form := url.Values{
			"name":              {"Google Chrome"},
			"package_type":      {"msi"},
			"source_type":       {"https"},
			"source_url":        {"https://example.com/app.msi"},
			"execution_context": {"system"},
			"enabled":           {"true"},
			"icon":              {"chrome"},
		}
		req := httptest.NewRequest(http.MethodPost, "/packages/new", strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.Set("csrf", "test-csrf")

		err := h.SavePackage(c)
		assert.NoError(t, err)
		assert.Equal(t, "/tenant/1/software/packages", rec.Header().Get("HX-Redirect"))

		all, err := model.GetAllSelfServicePackages(t.Context())
		require.NoError(t, err)
		assert.Len(t, all, 1)
		assert.Equal(t, "Google Chrome", all[0].Name)
		assert.True(t, strings.HasPrefix(all[0].Icon, "data:image/svg+xml;base64,"))
	})

	t.Run("update package", func(t *testing.T) {
		all, err := model.GetAllSelfServicePackages(t.Context())
		require.NoError(t, err)
		require.Len(t, all, 1)
		pkg := all[0]

		form := url.Values{
			"name":              {"Google Chrome Updated"},
			"package_type":      {"msi"},
			"source_type":       {"https"},
			"source_url":        {"https://example.com/app.msi"},
			"execution_context": {"system"},
			"enabled":           {"true"},
		}
		req := httptest.NewRequest(http.MethodPost, "/packages/edit/"+pkg.ID.String(), strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkg.ID.String())
		c.Set("csrf", "test-csrf")

		err = h.UpdatePackage(c)
		assert.NoError(t, err)
		assert.Equal(t, "/tenant/1/software/packages", rec.Header().Get("HX-Redirect"))
	})

	t.Run("update package validation error and retarget", func(t *testing.T) {
		all, err := model.GetAllSelfServicePackages(t.Context())
		require.NoError(t, err)
		require.Len(t, all, 1)
		pkg := all[0]

		form := url.Values{
			"name":         {""},
			"package_type": {"msi"},
		}
		req := httptest.NewRequest(http.MethodPost, "/packages/edit/"+pkg.ID.String(), strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkg.ID.String())
		c.Set("csrf", "test-csrf")

		err = h.UpdatePackage(c)
		assert.NoError(t, err)
		assert.Contains(t, rec.Body.String(), "Package name is required")
		assert.Contains(t, rec.Header().Get("HX-Retarget"), "edit-package-error")
		assert.Equal(t, "innerHTML", rec.Header().Get("HX-Reswap"))
	})

	t.Run("assign package and keep duplicate error in modal", func(t *testing.T) {
		pkg := model.Client.SelfServicePackage.Query().OnlyX(t.Context())
		profile := model.Client.Profile.Create().SetName("Deployment").AddTenantIDs(defaultTenant.ID).SaveX(t.Context())
		form := url.Values{"profile_id": {strconv.Itoa(profile.ID)}}
		request := func() *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/software/packages/"+pkg.ID.String()+"/assign", strings.NewReader(form.Encode())).WithContext(initLocalesForTest(t))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)
			c.SetParamNames("id")
			c.SetParamValues(pkg.ID.String())
			c.Set("csrf", "test-csrf")
			require.NoError(t, h.AssignPackage(c))
			return rec
		}
		assert.Equal(t, "/tenant/1/software/packages", request().Header().Get("HX-Redirect"))
		duplicate := request()
		assert.Contains(t, duplicate.Body.String(), "already assigned")
		assert.Equal(t, "#assign-package-error-"+pkg.ID.String(), duplicate.Header().Get("HX-Retarget"))
		model.Client.Task.Delete().ExecX(t.Context())
	})

	t.Run("delete package", func(t *testing.T) {
		all, err := model.GetAllSelfServicePackages(t.Context())
		require.NoError(t, err)
		require.Len(t, all, 1)

		req := httptest.NewRequest(http.MethodDelete, "/packages/"+all[0].ID.String(), nil).WithContext(initLocalesForTest(t))
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(all[0].ID.String())
		c.Set("csrf", "test-csrf")

		err = h.DeletePackage(c)
		assert.NoError(t, err)
		assert.Equal(t, "/tenant/1/software/packages", rec.Header().Get("HX-Redirect"))

		remaining, err := model.GetAllSelfServicePackages(t.Context())
		require.NoError(t, err)
		assert.Empty(t, remaining)
	})

	t.Run("invalid delete ID targets existing page error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/packages/not-a-uuid", nil).WithContext(initLocalesForTest(t))
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues("not-a-uuid")
		c.Set("csrf", "test-csrf")
		require.NoError(t, h.DeletePackage(c))
		assert.Equal(t, "#error", rec.Header().Get("HX-Retarget"))
		assert.Equal(t, "outerHTML show:window:top", rec.Header().Get("HX-Reswap"))
		assert.Contains(t, rec.Body.String(), "Invalid package ID")
	})
}

func TestPackages_CustomIconPersistenceAndPriority(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	// Create default tenant for session users
	defaultTenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())

	// Custom user uploaded icon for a package named "Mozilla Firefox"
	customPNG := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

	ffPkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Mozilla Firefox",
		"Customized Firefox",
		"Browsers",
		"133.0",
		selfservicepackage.PackageTypeExe,
		selfservicepackage.SourceTypeUpload,
		"",
		"/firefox.exe",
		"hash_firefox_custom",
		selfservicepackage.ExecutionContextSystem,
		"",
		customPNG,
		true,
	)
	require.NoError(t, err)

	// Verify DB initially has custom icon
	dbPkg, err := model.GetSelfServicePackageByID(t.Context(), ffPkg.ID)
	require.NoError(t, err)
	assert.Equal(t, customPNG, dbPkg.Icon)

	// 1. Call APIGetPackages
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req = withPackageSession(t, h, model, req)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err = h.APIGetPackages(c)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Verify response body retains user's exact custom icon (not overwritten by brand fallback)
	resBody := rec.Body.String()
	assert.Contains(t, resBody, customPNG)

	// Verify DB record was NOT mutated / overwritten
	dbPkgAfter, err := model.GetSelfServicePackageByID(t.Context(), ffPkg.ID)
	require.NoError(t, err)
	assert.Equal(t, customPNG, dbPkgAfter.Icon, "Custom uploaded icon must remain untouched in DB across APIGetPackages listing")
}

func TestPackages_BrandFallbackWithoutUpload(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{
		Model: model,
	}

	// Create default tenant for session users
	defaultTenant := client.Tenant.Create().SetDescription("DefaultTenant").SetIsDefault(true).SaveX(t.Context())

	// Package named "Mozilla Firefox" created without an uploaded custom icon
	ffPkg, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		defaultTenant.ID,
		"Mozilla Firefox",
		"Official Winget Package",
		"Browsers",
		"133.0",
		selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS,
		"Mozilla.Firefox",
		"",
		"",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	// Call APIGetPackages
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
	req = withPackageSession(t, h, model, req)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err = h.APIGetPackages(c)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Response should resolve to official full-color Firefox SVG
	expectedBrandIcon := icons.GetBrandIcon("firefox")
	require.NotEmpty(t, expectedBrandIcon)
	resBody := rec.Body.String()
	assert.Contains(t, resBody, expectedBrandIcon, "APIGetPackages should return official brand icon fallback for Mozilla Firefox")

	// Verify DB record was not destructively mutated
	dbPkgAfter, err := model.GetSelfServicePackageByID(t.Context(), ffPkg.ID)
	require.NoError(t, err)
	assert.Equal(t, "", dbPkgAfter.Icon, "Database icon field should remain empty when not set by user")
}

// TestPackages_TenantIsolation_APIGetPackages verifies that session users see only their tenant's packages.
func TestPackages_TenantIsolation_APIGetPackages(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}

	// Create two tenants
	tenantA := client.Tenant.Create().SetDescription("Tenant A").SetIsDefault(true).SaveX(t.Context())
	tenantB := client.Tenant.Create().SetDescription("Tenant B").SetIsDefault(false).SaveX(t.Context())

	// Create packages for each tenant
	pkgA, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantA.ID,
		"Package A",
		"Owned by Tenant A",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/pkgA.msi",
		"hashA",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	_, err = model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantB.ID,
		"Package B",
		"Owned by Tenant B",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/pkgB.msi",
		"hashB",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	t.Run("tenant A session user lists only tenant A packages", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := h.APIGetPackages(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		var packages []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &packages))

		// Should see only Package A
		assert.Len(t, packages, 1, "tenant A user should see exactly 1 package")
		assert.Equal(t, pkgA.ID.String(), packages[0]["id"])
		assert.Equal(t, "Package A", packages[0]["name"])
	})
}

// TestPackages_TenantIsolation_DownloadPackage verifies that session users cannot download other tenants' packages.
func TestPackages_TenantIsolation_DownloadPackage(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}

	// Create two tenants
	tenantA := client.Tenant.Create().SetDescription("Tenant A").SetIsDefault(true).SaveX(t.Context())
	tenantB := client.Tenant.Create().SetDescription("Tenant B").SetIsDefault(false).SaveX(t.Context())

	// Create a package file and packages for each tenant
	tmpDir := t.TempDir()
	fileA := filepath.Join(tmpDir, "pkgA.msi")
	require.NoError(t, os.WriteFile(fileA, []byte("package-a-content"), 0644))

	fileB := filepath.Join(tmpDir, "pkgB.msi")
	require.NoError(t, os.WriteFile(fileB, []byte("package-b-content"), 0644))

	pkgA, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantA.ID,
		"Package A",
		"Owned by Tenant A",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		fileA,
		"hashA",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	pkgB, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantB.ID,
		"Package B",
		"Owned by Tenant B",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		fileB,
		"hashB",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	t.Run("tenant A user can download own package", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkgA.ID.String(), nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkgA.ID.String())

		err := h.DownloadPackage(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []byte("package-a-content"), rec.Body.Bytes())
	})

	t.Run("tenant A user cannot download tenant B package (fail-closed 404)", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkgB.ID.String(), nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkgB.ID.String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusNotFound, he.Code, "should return 404, not expose existence")
		assert.Equal(t, "Package not found", he.Message)
	})
}

// TestPackages_TenantIsolation_InvalidSession verifies that requests without valid tenant context are rejected.
func TestPackages_TenantIsolation_InvalidSession(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}
	h := &Handler{Model: model}

	t.Run("request without session is rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := h.APIGetPackages(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)
	})

	t.Run("download request without session is rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+uuid.New().String(), nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(uuid.New().String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)
	})
}

// TestPackages_TenantIsolation_DisabledPackage verifies that disabled packages are not listed.
func TestPackages_TenantIsolation_DisabledPackage(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}

	tenantA := client.Tenant.Create().SetDescription("Tenant A").SetIsDefault(true).SaveX(t.Context())

	// Create both enabled and disabled packages for tenant A
	pkgEnabled, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantA.ID,
		"Enabled Package",
		"This is enabled",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/enabled.msi",
		"hashEnabled",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	pkgDisabled, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantA.ID,
		"Disabled Package",
		"This is disabled",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/disabled.msi",
		"hashDisabled",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		false,
	)
	require.NoError(t, err)

	t.Run("API list excludes disabled packages", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := h.APIGetPackages(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		var packages []map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &packages))

		assert.Len(t, packages, 1, "should only list enabled packages")
		assert.Equal(t, pkgEnabled.ID.String(), packages[0]["id"])
		assert.NotEqual(t, pkgDisabled.ID.String(), packages[0]["id"])
	})

	t.Run("disabled package download returns fail-closed 404 with real file", func(t *testing.T) {
		// Create a real temporary file with unique content for the disabled package
		tmpDir := t.TempDir()
		disabledFilePath := filepath.Join(tmpDir, "disabled_pkg.msi")
		disabledContent := []byte("DISABLED_PKG_MARKER_123456789")
		require.NoError(t, os.WriteFile(disabledFilePath, disabledContent, 0o600))

		// Update the disabled package to use the real file
		_, err := model.UpdateSelfServicePackageForTenant(
			t.Context(),
			tenantA.ID,
			pkgDisabled.ID,
			pkgDisabled.Name,
			pkgDisabled.Description,
			pkgDisabled.Category,
			pkgDisabled.Version,
			pkgDisabled.PackageType,
			pkgDisabled.SourceType,
			pkgDisabled.SourceURL,
			disabledFilePath,
			hex.EncodeToString(sha256.New().Sum(disabledContent)),
			pkgDisabled.ExecutionContext,
			pkgDisabled.SilentArgs,
			pkgDisabled.Icon,
			pkgDisabled.Enabled,
		)
		require.NoError(t, err)

		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkgDisabled.ID.String(), nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkgDisabled.ID.String())

		err = h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusNotFound, he.Code)

		// Verify the response body does not contain the file content
		assert.NotContains(t, rec.Body.String(), "DISABLED_PKG_MARKER")
	})
}

// TestPackages_TenantIsolation_NoDefaultTenant verifies fail-closed behavior when default tenant is missing.
func TestPackages_TenantIsolation_NoDefaultTenant(t *testing.T) {
	e := echo.New()
	client := enttest.Open(t, "sqlite3", "file:ent?mode=memory&_fk=1")
	defer client.Close()

	model := &models.Model{Client: client}

	// Intentionally do NOT create a default tenant
	tenantA := client.Tenant.Create().SetDescription("Tenant A").SetIsDefault(false).SaveX(t.Context())

	pkgA, err := model.CreateSelfServicePackageForTenant(
		t.Context(),
		tenantA.ID,
		"Package A",
		"Test package",
		"General",
		"1.0.0",
		selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload,
		"",
		"/pkg.msi",
		"hash123",
		selfservicepackage.ExecutionContextSystem,
		"",
		"",
		true,
	)
	require.NoError(t, err)

	t.Run("APIGetPackages without default tenant returns 401", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages", nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := h.APIGetPackages(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)

		// Verify no package data is revealed
		assert.NotContains(t, rec.Body.String(), pkgA.ID.String())
		assert.NotContains(t, rec.Body.String(), "Package A")
	})

	t.Run("DownloadPackage without default tenant returns 401", func(t *testing.T) {
		h := &Handler{Model: model}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/packages/download/"+pkgA.ID.String(), nil)
		req = withPackageSession(t, h, model, req)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("id")
		c.SetParamValues(pkgA.ID.String())

		err := h.DownloadPackage(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		require.True(t, ok)
		assert.Equal(t, http.StatusUnauthorized, he.Code)

		// Verify no file content is revealed
		assert.NotContains(t, rec.Body.String(), pkgA.ID.String())
	})
}
