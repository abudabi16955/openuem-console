package models

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
	"github.com/stretchr/testify/require"
)

func createTenantPackage(t *testing.T, model *Model, tenantID int, name, filePath string, packageType selfservicepackage.PackageType) string {
	t.Helper()
	pkg, err := model.CreateSelfServicePackageForTenant(context.Background(), tenantID, name, "", "General", "1.0", packageType,
		selfservicepackage.SourceTypeUpload, "Microsoft."+name, filePath, "abc", selfservicepackage.ExecutionContextSystem, "/qn", "", true)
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
	require.Equal(t, linkedFile, createdTask.MsiPath)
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
