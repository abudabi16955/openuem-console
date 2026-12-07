package models

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
	"github.com/stretchr/testify/require"
)

func createTenantPackage(t *testing.T, model *Model, tenantID int, name, filePath string, packageType selfservicepackage.PackageType) string {
	t.Helper()
	pkg, err := model.CreateSelfServicePackageForTenant(context.Background(), tenantID, name, "", "General", "1.0", packageType,
		selfservicepackage.SourceTypeUpload, "Microsoft."+name, filePath, strings.Repeat("a", 64), selfservicepackage.ExecutionContextSystem, "/qn", "", true)
	require.NoError(t, err)
	return pkg.ID.String()
}

func TestSelfServicePackageTenantIsolationAssignmentAndCleanup(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:tenant-packages?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenantA := client.Tenant.Create().SetDescription("A").SaveX(ctx)
	tenantB := client.Tenant.Create().SetDescription("B").SaveX(ctx)
	profileA := client.Profile.Create().SetName("Profile A").AddTenantIDs(tenantA.ID).SaveX(ctx)
	profileB := client.Profile.Create().SetName("Profile B").AddTenantIDs(tenantB.ID).SaveX(ctx)

	managed := t.TempDir()
	linkedFile := filepath.Join(managed, "linked.msi")
	require.NoError(t, os.WriteFile(linkedFile, []byte("linked"), 0o600))
	createTenantPackage(t, &model, tenantA.ID, "Linked", linkedFile, selfservicepackage.PackageTypeMsi)
	linkedPkg, err := model.GetSelfServicePackagesForTenant(ctx, tenantA.ID)
	require.NoError(t, err)
	require.Len(t, linkedPkg, 1)

	_, err = model.GetSelfServicePackageForTenant(ctx, tenantB.ID, linkedPkg[0].ID)
	require.Error(t, err)
	err = model.AssignSelfServicePackageToProfile(ctx, tenantA.ID, profileB.ID, linkedPkg[0].ID)
	require.Error(t, err)
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, tenantA.ID, profileA.ID, linkedPkg[0].ID))
	createdTask := client.Task.Query().OnlyX(ctx)
	require.Equal(t, task.TypeMsiInstall, createdTask.Type)
	require.Empty(t, createdTask.PackageBranch)
	require.True(t, createdTask.QuerySelfServicePackage().ExistX(ctx))
	require.Equal(t, "uploaded-msi:"+linkedPkg[0].ID.String(), createdTask.MsiPath)
	require.Empty(t, createdTask.MsiFileHash)
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, tenantA.ID, profileA.ID, linkedPkg[0].ID), ErrPackageAlreadyAssigned)
	require.Equal(t, 1, client.Task.Query().CountX(ctx))

	profiles, err := model.DeleteSelfServicePackageForTenant(ctx, tenantA.ID, linkedPkg[0].ID, managed)
	require.ErrorIs(t, err, ErrPackageInUse)
	require.Len(t, profiles, 1)
	_, err = os.Stat(linkedFile)
	require.NoError(t, err)

	unusedFile := filepath.Join(managed, "unused.msi")
	require.NoError(t, os.WriteFile(unusedFile, []byte("unused"), 0o600))
	createTenantPackage(t, &model, tenantA.ID, "Unused", unusedFile, selfservicepackage.PackageTypeMsi)
	packages, err := model.GetSelfServicePackagesForTenant(ctx, tenantA.ID)
	require.NoError(t, err)
	var unused = packages[0]
	if unused.Name != "Unused" {
		unused = packages[1]
	}
	_, err = model.DeleteSelfServicePackageForTenant(ctx, tenantA.ID, unused.ID, managed)
	require.NoError(t, err)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenantA.ID, unused.ID)
	require.Error(t, err)
	require.NoFileExists(t, unusedFile)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.msi")
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0o600))
	createTenantPackage(t, &model, tenantA.ID, "Outside", outsideFile, selfservicepackage.PackageTypeMsi)
	packages, err = model.GetSelfServicePackagesForTenant(ctx, tenantA.ID)
	require.NoError(t, err)
	var outside = packages[0]
	for _, candidate := range packages {
		if candidate.Name == "Outside" {
			outside = candidate
		}
	}
	_, err = model.DeleteSelfServicePackageForTenant(ctx, tenantA.ID, outside.ID, managed)
	require.Error(t, err)
	require.FileExists(t, outsideFile)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenantA.ID, outside.ID)
	require.NoError(t, err)
}

func TestDeleteSelfServicePackageBlocksLegacyTaskAndSymlink(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:legacy-packages?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	prof := client.Profile.Create().SetName("Profile").AddTenantIDs(tenant.ID).SaveX(ctx)
	managed := t.TempDir()
	file := filepath.Join(managed, "legacy.msi")
	require.NoError(t, os.WriteFile(file, []byte("legacy"), 0o600))
	pkgID := createTenantPackage(t, &model, tenant.ID, "Legacy", file, selfservicepackage.PackageTypeMsi)
	pkg, err := model.GetSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(pkgID))
	require.NoError(t, err)
	client.Task.Create().SetName("legacy").SetType(task.TypeMsiInstall).SetMsiPath(file).SetProfileID(prof.ID).SaveX(ctx)
	profiles, err := model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, pkg.ID, managed)
	require.ErrorIs(t, err, ErrPackageInUse)
	require.Len(t, profiles, 1)

	symlink := filepath.Join(managed, "link.msi")
	require.NoError(t, os.Symlink(file, symlink))
	symlinkID := createTenantPackage(t, &model, tenant.ID, "Symlink", symlink, selfservicepackage.PackageTypeMsi)
	_, err = model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(symlinkID), managed)
	require.ErrorContains(t, err, "not a regular file")
	require.FileExists(t, file)
}

func TestDeleteSelfServicePackageRestoresQuarantineOnDatabaseFailure(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:quarantine-rollback?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	managed := t.TempDir()
	file := filepath.Join(managed, "rollback.msi")
	require.NoError(t, os.WriteFile(file, []byte("package"), 0o600))
	model := Model{Client: client, BeforePackageDelete: func() error { return errors.New("injected delete failure") }}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	pkgID := createTenantPackage(t, &model, tenant.ID, "Rollback", file, selfservicepackage.PackageTypeMsi)
	_, err := model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(pkgID), managed)
	require.ErrorContains(t, err, "injected delete failure")
	require.FileExists(t, file)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(pkgID))
	require.NoError(t, err)
	matches, err := filepath.Glob(file + ".deleting-*")
	require.NoError(t, err)
	require.Empty(t, matches)
}

func TestDeleteSelfServicePackageReportsRestoreFailure(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:quarantine-restore-failure?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	managed := t.TempDir()
	file := filepath.Join(managed, "restore.msi")
	require.NoError(t, os.WriteFile(file, []byte("package"), 0o600))
	model := Model{
		Client:              client,
		BeforePackageDelete: func() error { return errors.New("injected delete failure") },
		RestorePackageFile:  func(_, _ string) error { return errors.New("injected restore failure") },
	}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	pkgID := createTenantPackage(t, &model, tenant.ID, "Restore", file, selfservicepackage.PackageTypeMsi)
	_, err := model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(pkgID), managed)
	require.ErrorContains(t, err, "injected restore failure")
	require.NoFileExists(t, file)
	matches, globErr := filepath.Glob(file + ".deleting-*")
	require.NoError(t, globErr)
	require.Len(t, matches, 1)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenant.ID, uuid.MustParse(pkgID))
	require.NoError(t, err)
}

func TestAssignWingetPackageUsesDeclarativeFields(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:winget-package?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	profile := client.Profile.Create().SetName("Profile").AddTenantIDs(tenant.ID).SaveX(ctx)
	pkg, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "VS Code", "", "Development", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "Microsoft.VisualStudioCode", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, pkg.ID))
	created := client.Task.Query().OnlyX(ctx)
	require.Equal(t, task.TypeWingetInstall, created.Type)
	require.Equal(t, "Microsoft.VisualStudioCode", created.PackageID)
	require.Equal(t, "VS Code", created.PackageName)
	require.True(t, created.PackageLatest)
}

func TestAssignRejectsMissingOrInvalidPackageSources(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:invalid-package-sources?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	profile := client.Profile.Create().SetName("Profile").AddTenantIDs(tenant.ID).SaveX(ctx)
	winget, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "Broken Winget", "", "General", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, winget.ID), ErrPackageSourceMissing)
	upload, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "Broken MSI", "", "General", "", selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeUpload, "", "/srv/private/file.msi", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, upload.ID), ErrPackageSourceMissing)
	httpsPackage, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "HTTPS MSI", "", "General", "", selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeHTTPS, "file:///srv/private/file.msi", "", "", selfservicepackage.ExecutionContextSystem, "/qn", "", true)
	require.NoError(t, err)
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, httpsPackage.ID), ErrPackageSourceInvalid)
	require.Zero(t, client.Task.Query().CountX(ctx))
	validHTTPS, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "Valid HTTPS MSI", "", "General", "", selfservicepackage.PackageTypeMsi,
		selfservicepackage.SourceTypeHTTPS, "https://downloads.example.test/setup.msi", "", "", selfservicepackage.ExecutionContextSystem, "/qn", "", true)
	require.NoError(t, err)
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, validHTTPS.ID))
	created := client.Task.Query().OnlyX(ctx)
	require.Equal(t, task.TypeMsiInstall, created.Type)
	require.Equal(t, "https://downloads.example.test/setup.msi", created.MsiPath)
	require.Equal(t, "/qn", created.MsiArguments)
	require.Empty(t, created.MsiFileHash)
}

func TestGlobalAndSiteScopesAndLegacyWingetBlocking(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:global-site-packages?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	site := client.Site.Create().SetDescription("Site").SetTenantID(tenant.ID).SaveX(ctx)
	siteProfile := client.Profile.Create().SetName("Site profile").AddSiteIDs(site.ID).SaveX(ctx)
	globalProfile := client.Profile.Create().SetName("Global profile").SaveX(ctx)

	globalPackage, err := model.CreateSelfServicePackageForTenant(ctx, -1, "Global Winget", "", "General", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "Vendor.Global", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, -1, globalProfile.ID, globalPackage.ID))
	require.Error(t, model.AssignSelfServicePackageToProfile(ctx, tenant.ID, siteProfile.ID, globalPackage.ID))

	sitePackage, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "Site Winget", "", "General", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "Vendor.Site", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	client.Task.Create().SetName("legacy winget").SetType(task.TypeWingetInstall).SetPackageID("Vendor.Site").SetProfileID(siteProfile.ID).SaveX(ctx)
	profiles, err := model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, sitePackage.ID, t.TempDir())
	require.ErrorIs(t, err, ErrPackageInUse)
	require.Len(t, profiles, 1)
	require.Equal(t, siteProfile.ID, profiles[0].ID)
}

func TestConcurrentAssignmentCreatesAtMostOneTask(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:concurrent-package?mode=memory&cache=shared&_fk=1&_busy_timeout=5000")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	prof := client.Profile.Create().SetName("Profile").AddTenantIDs(tenant.ID).SaveX(ctx)
	pkg, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "VS Code", "", "Development", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "Microsoft.VisualStudioCode", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = model.AssignSelfServicePackageToProfile(ctx, tenant.ID, prof.ID, pkg.ID)
		}()
	}
	close(start)
	wg.Wait()
	require.Equal(t, 1, client.Task.Query().CountX(ctx))
}

func TestPackageRowLockSQLIsPostgresOnly(t *testing.T) {
	postgresSelector := entsql.Dialect(dialect.Postgres).Select("id").From(entsql.Table("self_service_packages"))
	applyPackageRowLock(postgresSelector, dialect.Postgres)
	query, _ := postgresSelector.Query()
	require.Contains(t, query, "FOR UPDATE")

	sqliteSelector := entsql.Dialect(dialect.SQLite).Select("id").From(entsql.Table("self_service_packages"))
	applyPackageRowLock(sqliteSelector, dialect.SQLite)
	query, _ = sqliteSelector.Query()
	require.NotContains(t, query, "FOR UPDATE")
}

func TestConcurrentAssignDeleteNeverLeavesOrphanTask(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:assign-delete-race?mode=memory&cache=shared&_fk=1&_busy_timeout=5000")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	profile := client.Profile.Create().SetName("Profile").AddTenantIDs(tenant.ID).SaveX(ctx)
	pkg, err := model.CreateSelfServicePackageForTenant(ctx, tenant.ID, "Race", "", "General", "", selfservicepackage.PackageTypeWinget,
		selfservicepackage.SourceTypeHTTPS, "Vendor.Race", "", "", selfservicepackage.ExecutionContextSystem, "", "", true)
	require.NoError(t, err)
	start := make(chan struct{})
	managed := t.TempDir()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_ = model.AssignSelfServicePackageToProfile(ctx, tenant.ID, profile.ID, pkg.ID)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, _ = model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, pkg.ID, managed)
	}()
	close(start)
	wg.Wait()
	_, packageErr := model.GetSelfServicePackageForTenant(ctx, tenant.ID, pkg.ID)
	taskCount := client.Task.Query().CountX(ctx)
	if ent.IsNotFound(packageErr) {
		require.Zero(t, taskCount)
	}
	if taskCount > 0 {
		require.NoError(t, packageErr)
	}
}

func TestUploadedEXEProfileAssignmentAndEdit(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:exe-profile?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	a := client.Tenant.Create().SetDescription("Tenant A").SaveX(ctx)
	b := client.Tenant.Create().SetDescription("Tenant B").SaveX(ctx)
	profileA := client.Profile.Create().SetName("Tenant A profile").AddTenantIDs(a.ID).SaveX(ctx)
	profileB := client.Profile.Create().SetName("Tenant B profile").AddTenantIDs(b.ID).SaveX(ctx)

	payload := []byte("example EXE payload")
	file := filepath.Join(t.TempDir(), "installer.exe")
	require.NoError(t, os.WriteFile(file, payload, 0o600))
	exe := uuid.MustParse(createTenantPackage(t, &model, a.ID, "Editor", file, selfservicepackage.PackageTypeExe))
	otherEXE := uuid.MustParse(createTenantPackage(t, &model, b.ID, "Editor", file, selfservicepackage.PackageTypeExe))
	detection := EXEProfileDetection{Name: " Example Editor ", Version: " 1.0 ", Timeout: 60}

	require.Error(t, model.AssignSelfServicePackageToProfile(ctx, a.ID, profileA.ID, otherEXE, detection))
	require.Error(t, model.AssignSelfServicePackageToProfile(ctx, a.ID, profileB.ID, exe, detection))
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, a.ID, profileA.ID, exe, EXEProfileDetection{}), ErrEXEProfileDetection)
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, a.ID, profileA.ID, exe, detection))
	require.ErrorIs(t, model.AssignSelfServicePackageToProfile(ctx, a.ID, profileA.ID, exe, detection), ErrPackageAlreadyAssigned)

	created := client.Task.Query().WithSelfServicePackage().OnlyX(ctx)
	require.Equal(t, task.TypeExeInstall, created.Type)
	require.Equal(t, exe, created.Edges.SelfServicePackage.ID)
	require.Equal(t, "Example Editor", created.ExeDetectionName)
	require.Equal(t, "1.0", created.ExeDetectionVersion)
	require.EqualValues(t, len(payload), created.ExeSize)
	require.Equal(t, 60, created.Timeout)

	detection.Version = "2.0"
	require.Error(t, model.UpdateEXEProfileTask(ctx, b.ID, created.ID, "Changed", detection))
	require.NoError(t, model.UpdateEXEProfileTask(ctx, a.ID, created.ID, "Changed", detection))
	updated := client.Task.Query().WithSelfServicePackage().OnlyX(ctx)
	require.Equal(t, task.TypeExeInstall, updated.Type)
	require.Equal(t, exe, updated.Edges.SelfServicePackage.ID)
	require.Equal(t, "2.0", updated.ExeDetectionVersion)
	require.Equal(t, created.Version+1, updated.Version)

	require.ErrorIs(t, model.CloneTask(created.ID, "Cross tenant", profileB.ID, 1), ErrPackageAssignmentUnsupported)
	require.Equal(t, 1, client.Task.Query().CountX(ctx))
}

// A record whose managed file is already gone (for example removed by hand) must
// still be deletable, otherwise the catalog row can never be cleaned up.
func TestDeleteSelfServicePackageSucceedsWhenManagedFileIsMissing(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:missing-file-packages?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenant := client.Tenant.Create().SetDescription("Tenant").SaveX(ctx)
	managed := t.TempDir()

	missing := filepath.Join(managed, "gone.msi")
	pkgID := uuid.MustParse(createTenantPackage(t, &model, tenant.ID, "Gone", missing, selfservicepackage.PackageTypeMsi))
	profiles, err := model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, pkgID, managed)
	require.NoError(t, err)
	require.Empty(t, profiles)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenant.ID, pkgID)
	require.Error(t, err, "the record must be removed")

	// An existing file outside the managed directory is still rejected and left alone.
	outside := filepath.Join(t.TempDir(), "outside.msi")
	require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o600))
	outsideID := uuid.MustParse(createTenantPackage(t, &model, tenant.ID, "Outside", outside, selfservicepackage.PackageTypeMsi))
	_, err = model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, outsideID, managed)
	require.Error(t, err)
	_, err = model.GetSelfServicePackageForTenant(ctx, tenant.ID, outsideID)
	require.NoError(t, err, "the record must be kept")
	require.FileExists(t, outside)

	// A symlink is still rejected when the file is present.
	target := filepath.Join(managed, "target.msi")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(managed, "link.msi")
	require.NoError(t, os.Symlink(target, link))
	linkID := uuid.MustParse(createTenantPackage(t, &model, tenant.ID, "Link", link, selfservicepackage.PackageTypeMsi))
	_, err = model.DeleteSelfServicePackageForTenant(ctx, tenant.ID, linkID, managed)
	require.ErrorContains(t, err, "not a regular file")
	require.FileExists(t, target)
}

// S-05: the packages list and the linked-profile lookup use the same scope. A package
// of the global scope is only listed in the global scope, where its global profile is
// found; a tenant context neither lists global packages nor counts global profiles, and
// a tenant package cannot be assigned to a global profile (so no assignment is hidden).
func TestPackageProfileBatchScopeMatchesPackageScope(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:profile-batch-scope?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := Model{Client: client}
	tenantX := client.Tenant.Create().SetDescription("X").SaveX(ctx)
	globalProfile := client.Profile.Create().SetName("Global profile").SaveX(ctx)
	tenantProfile := client.Profile.Create().SetName("Tenant X profile").AddTenantIDs(tenantX.ID).SaveX(ctx)
	managed := t.TempDir()
	globalFile := filepath.Join(managed, "global.msi")
	tenantFile := filepath.Join(managed, "tenant.msi")
	require.NoError(t, os.WriteFile(globalFile, []byte("g"), 0o600))
	require.NoError(t, os.WriteFile(tenantFile, []byte("t"), 0o600))
	globalPkg := uuid.MustParse(createTenantPackage(t, &model, -1, "GlobalPkg", globalFile, selfservicepackage.PackageTypeMsi))
	tenantPkg := uuid.MustParse(createTenantPackage(t, &model, tenantX.ID, "TenantPkg", tenantFile, selfservicepackage.PackageTypeMsi))

	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, -1, globalProfile.ID, globalPkg))
	require.NoError(t, model.AssignSelfServicePackageToProfile(ctx, tenantX.ID, tenantProfile.ID, tenantPkg))
	require.Error(t, model.AssignSelfServicePackageToProfile(ctx, tenantX.ID, globalProfile.ID, tenantPkg), "a tenant package cannot join a global profile")
	require.Error(t, model.AssignSelfServicePackageToProfile(ctx, -1, tenantProfile.ID, globalPkg), "a global package cannot join a tenant profile")

	names := func(profiles []*ent.Profile) []string {
		out := make([]string, 0, len(profiles))
		for _, p := range profiles {
			out = append(out, p.Name)
		}
		return out
	}
	listed := func(tenantID int) []*ent.SelfServicePackage {
		pkgs, err := model.GetSelfServicePackagesForTenant(ctx, tenantID)
		require.NoError(t, err)
		return pkgs
	}

	inTenant := listed(tenantX.ID)
	require.Len(t, inTenant, 1, "global packages are not listed in a tenant context")
	require.Equal(t, tenantPkg, inTenant[0].ID)
	got, err := model.GetSelfServicePackageProfilesBatch(ctx, tenantX.ID, inTenant)
	require.NoError(t, err)
	require.Equal(t, []string{"Tenant X profile"}, names(got[tenantPkg]))

	inGlobal := listed(-1)
	require.Len(t, inGlobal, 1)
	require.Equal(t, globalPkg, inGlobal[0].ID)
	got, err = model.GetSelfServicePackageProfilesBatch(ctx, -1, inGlobal)
	require.NoError(t, err)
	require.Equal(t, []string{"Global profile"}, names(got[globalPkg]), "the global profile is found in the global scope")
}
