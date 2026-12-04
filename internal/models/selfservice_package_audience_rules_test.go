package models

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/stretchr/testify/require"
)

// B-02: packages saved before the audience existed are never granted an audience.
func TestLegacyPackagesStayInvisibleWithoutBackfill(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-no-backfill")
	legacy := f.create(t, f.tenantA, "legacy", true)
	legacyDisabled := f.create(t, f.tenantA, "legacy-off", false)
	chosen := f.create(t, f.tenantA, "chosen", true, PackageAudience{All: true})
	past := time.Now().Add(-90 * 24 * time.Hour)
	for _, id := range []uuid.UUID{legacy.ID, legacyDisabled.ID, chosen.ID} {
		f.model.Client.SelfServicePackage.UpdateOneID(id).SetUpdatedAt(past).ExecX(ctx)
	}

	n, err := f.model.CountEnabledPackagesWithoutAudience(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n, "only the enabled package without a decision is reported")

	// Repeating the report (a console restart) changes nothing.
	for range 2 {
		_, err = f.model.CountEnabledPackagesWithoutAudience(ctx)
		require.NoError(t, err)
	}
	require.False(t, f.model.Client.SelfServicePackage.GetX(ctx, legacy.ID).SelfServiceAll, "no silent self_service_all=true")
	require.Empty(t, f.model.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(legacy.ID)).QueryRecipients().AllX(ctx))
	for _, a := range []string{f.agentA1.ID, f.agentA2.ID} {
		require.False(t, f.model.AgentCanAccessPortalPackage(ctx, f.tenantA, a, legacy.ID), "legacy package is visible to nobody")
	}
}

// B-02: the removed backfill must not come back under any name.
func TestNoSilentSelfServiceAllBackfillInSource(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "_templ.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		require.NotContains(t, string(src), "BackfillSelfServiceAll", path)
		require.NotContains(t, string(src), "SetSelfServiceAll(true)", path)
		return nil
	})
	require.NoError(t, err)
}

// B-06: all/selected are refused for the global scope (tenantID -1); "nobody" is fine.
func TestAudienceRejectedForGlobalScope(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-global-scope")
	create := func(name string, a PackageAudience) error {
		_, err := f.model.CreateSelfServicePackageForTenant(ctx, -1, name, "", "General", "1.0",
			selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/"+name+".msi", "", "",
			selfservicepackage.ExecutionContextSystem, "", "", true, a)
		return err
	}
	require.ErrorIs(t, create("global-all", PackageAudience{All: true}), ErrPackageAudienceNeedsTenant)
	require.ErrorIs(t, create("global-sel", PackageAudience{RecipientIDs: []string{f.agentA1.ID}}), ErrPackageAudienceNeedsTenant)
	require.Zero(t, f.model.Client.SelfServicePackage.Query().CountX(ctx), "nothing stored")
	require.NoError(t, create("global-none", PackageAudience{}))

	pkg := f.model.Client.SelfServicePackage.Query().OnlyX(ctx)
	_, err := f.model.SetSelfServicePackageAudience(ctx, -1, pkg.ID, PackageAudience{All: true})
	require.ErrorIs(t, err, ErrPackageAudienceNeedsTenant)
	_, err = f.model.UpdateSelfServicePackageForTenant(ctx, -1, pkg.ID, "global-none", "", "General", "1.0",
		selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeHTTPS, "https://example.com/x.msi", "", "",
		selfservicepackage.ExecutionContextSystem, "", "", true, PackageAudience{RecipientIDs: []string{f.agentA1.ID}})
	require.ErrorIs(t, err, ErrPackageAudienceNeedsTenant)
	require.False(t, f.model.Client.SelfServicePackage.GetX(ctx, pkg.ID).SelfServiceAll)
}

// B-09: a ZIP cannot be assigned to a profile, so without an audience nothing delivers it.
func TestZIPNeedsAudience(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-zip")
	createZIP := func(name string, a PackageAudience) error {
		_, err := f.model.CreateSelfServicePackageForTenant(ctx, f.tenantA, name, "", "General", "1.0",
			selfservicepackage.PackageTypeZip, selfservicepackage.SourceTypeHTTPS, "https://example.com/"+name+".zip", "", "",
			selfservicepackage.ExecutionContextSystem, "", "", true, a)
		return err
	}
	require.ErrorIs(t, createZIP("zip-none", PackageAudience{}), ErrPackageZIPNeedsAudience)
	require.Zero(t, f.model.Client.SelfServicePackage.Query().CountX(ctx))
	require.NoError(t, createZIP("zip-all", PackageAudience{All: true}))
	pkg := f.model.Client.SelfServicePackage.Query().OnlyX(ctx)
	_, err := f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{})
	require.ErrorIs(t, err, ErrPackageZIPNeedsAudience, "removing a ZIP from the portal is refused")
	require.True(t, f.model.Client.SelfServicePackage.GetX(ctx, pkg.ID).SelfServiceAll, "audience kept")
}

// B-04: an uploaded EXE can only get an audience once a profile carries its exe_install task.
func TestUploadedEXEAudienceNeedsProfileAssignment(t *testing.T) {
	ctx := context.Background()
	f := newAudienceFixture(t, "audience-exe")
	file := filepath.Join(t.TempDir(), "setup.exe")
	require.NoError(t, os.WriteFile(file, []byte("exe payload"), 0o600))
	createEXE := func(name string, a PackageAudience) error {
		_, err := f.model.CreateSelfServicePackageForTenant(ctx, f.tenantA, name, "", "General", "1.0",
			selfservicepackage.PackageTypeExe, selfservicepackage.SourceTypeUpload, "", file, strings.Repeat("a", 64),
			selfservicepackage.ExecutionContextSystem, "", "", true, a)
		return err
	}
	require.ErrorIs(t, createEXE("exe-all", PackageAudience{All: true}), ErrPackageEXENeedsProfile, "a new EXE has no profile yet")
	require.ErrorIs(t, createEXE("exe-sel", PackageAudience{RecipientIDs: []string{f.agentA1.ID}}), ErrPackageEXENeedsProfile)
	require.Zero(t, f.model.Client.SelfServicePackage.Query().CountX(ctx))
	require.NoError(t, createEXE("exe-none", PackageAudience{}))

	pkg := f.model.Client.SelfServicePackage.Query().OnlyX(ctx)
	_, err := f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{All: true})
	require.ErrorIs(t, err, ErrPackageEXENeedsProfile)
	require.False(t, f.model.Client.SelfServicePackage.GetX(ctx, pkg.ID).SelfServiceAll)

	prof := f.model.Client.Profile.Create().SetName("EXE profile").AddTenantIDs(f.tenantA).SaveX(ctx)
	require.NoError(t, f.model.AssignSelfServicePackageToProfile(ctx, f.tenantA, prof.ID, pkg.ID,
		EXEProfileDetection{Name: "Setup", Version: "1.0", Timeout: 60}))
	_, err = f.model.SetSelfServicePackageAudience(ctx, f.tenantA, pkg.ID, PackageAudience{All: true})
	require.NoError(t, err)
	require.True(t, f.model.Client.SelfServicePackage.GetX(ctx, pkg.ID).SelfServiceAll)
}
