package handlers

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *catalogFormFixture) uploadedPackage(t *testing.T, name, filePath string, pkgType selfservicepackage.PackageType) uuid.UUID {
	t.Helper()
	pkg, err := f.model.CreateSelfServicePackageForTenant(t.Context(), f.tenant, name, "", "General", "1.0", pkgType,
		selfservicepackage.SourceTypeUpload, "", filePath, strings.Repeat("a", 64), selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	return pkg.ID
}

func TestPackages_DeleteReportsTheRealReason(t *testing.T) {
	f := newCatalogFormFixture(t, "package-delete-messages")
	dir := f.h.getPackagesDir()
	deleteURL := func(id uuid.UUID) string { return "/software/packages/delete/" + id.String() }
	count := func() int { return f.model.Client.SelfServicePackage.Query().CountX(t.Context()) }

	t.Run("a missing file does not block deleting the record", func(t *testing.T) {
		id := f.uploadedPackage(t, "Gone", filepath.Join(dir, "gone.msi"), selfservicepackage.PackageTypeMsi)
		require.Equal(t, 1, count())
		rec := f.post(t, deleteURL(id), url.Values{}, f.h.DeletePackage, id.String())
		assert.Empty(t, rec.Header().Get("X-Package-Validation"), rec.Body.String())
		assert.NotEmpty(t, rec.Header().Get("HX-Redirect"))
		assert.Zero(t, count())
	})

	t.Run("a package assigned to a profile names the profiles", func(t *testing.T) {
		file := filepath.Join(dir, "used.msi")
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
		id := f.uploadedPackage(t, "Used", file, selfservicepackage.PackageTypeMsi)
		profile := f.model.Client.Profile.Create().SetName("Finance PCs").SetApplyToAll(true).AddTenantIDs(f.tenant).SaveX(t.Context())
		f.model.Client.Task.Create().SetName("used").SetProfileID(profile.ID).SetAgentType("windows").SetOrder(1).
			SetSelfServicePackageID(id).SetType("msi_install").SaveX(t.Context())
		rec := f.post(t, deleteURL(id), url.Values{}, f.h.DeletePackage, id.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Equal(t, "#delete-package-error-"+id.String(), rec.Header().Get("HX-Retarget"))
		assert.Contains(t, rec.Body.String(), "assigned to one or more profiles: Finance PCs")
		assert.FileExists(t, file)
		assert.Equal(t, 1, count())
		f.model.Client.Task.Delete().ExecX(t.Context())
		f.model.Client.SelfServicePackage.DeleteOneID(id).ExecX(t.Context())
	})

	t.Run("an unknown package says it was not found", func(t *testing.T) {
		rec := f.post(t, deleteURL(uuid.New()), url.Values{}, f.h.DeletePackage, uuid.NewString())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Contains(t, rec.Body.String(), "Package not found")
	})

	t.Run("any other failure keeps the file and shows the reason", func(t *testing.T) {
		target := filepath.Join(dir, "target.msi")
		require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
		link := filepath.Join(dir, "link.msi")
		require.NoError(t, os.Symlink(target, link))
		id := f.uploadedPackage(t, "Linked", link, selfservicepackage.PackageTypeMsi)
		rec := f.post(t, deleteURL(id), url.Values{}, f.h.DeletePackage, id.String())
		assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
		assert.Contains(t, rec.Body.String(), "Could not delete package: package file is not a regular file")
		assert.FileExists(t, target)
		assert.Equal(t, 1, count())
	})
}

func TestPackages_EXENeedsProfileMessageLinksToProfiles(t *testing.T) {
	f := newCatalogFormFixture(t, "package-exe-message")
	form := url.Values{
		"name": {"Setup"}, "package_type": {"exe"}, "source_type": {"upload"},
		"execution_context": {"system"}, "enabled": {"true"}, "self_service_scope": {"all"},
	}
	rec := f.postMultipart(t, "/packages/new", form, "setup.exe", f.h.SavePackage)
	body := rec.Body.String()
	assert.Equal(t, "error", rec.Header().Get("X-Package-Validation"))
	assert.Contains(t, body, "delivered through a profile")
	assert.Contains(t, body, `<a href="/tenant/1/profiles"`)
	assert.Contains(t, body, ">Go to Profiles</a>")
	assert.NotContains(t, body, "exe_install", "the internal task type is never shown")
}
