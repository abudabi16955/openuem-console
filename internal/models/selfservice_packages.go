package models

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/predicate"
	"github.com/open-uem/ent/profile"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/site"
	"github.com/open-uem/ent/task"
	"github.com/open-uem/ent/tenant"
	"github.com/open-uem/openuem-console/internal/views/filters"
	"github.com/open-uem/openuem-console/internal/views/partials"
)

var (
	ErrPackageAssignmentUnsupported = errors.New("package type cannot be represented by a profile task")
	ErrPackageInUse                 = errors.New("package is assigned to one or more profiles")
)

const selfServiceTaskMarker = "selfservice:"

func packageTenantPredicate(tenantID int) predicate.SelfServicePackage {
	if tenantID == -1 {
		return selfservicepackage.Not(selfservicepackage.HasTenant())
	}
	return selfservicepackage.HasTenantWith(tenant.ID(tenantID))
}

func (m *Model) CreateSelfServicePackage(ctx context.Context, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool) (*ent.SelfServicePackage, error) {
	create := m.Client.SelfServicePackage.Create().
		SetName(name).
		SetPackageType(pkgType).
		SetSourceType(sourceType).
		SetExecutionContext(execContext).
		SetEnabled(enabled)

	if description != "" {
		create.SetDescription(description)
	}
	if category != "" {
		create.SetCategory(category)
	}
	if version != "" {
		create.SetVersion(version)
	}
	if sourceURL != "" {
		create.SetSourceURL(sourceURL)
	}
	if filePath != "" {
		create.SetFilePath(filePath)
	}
	if checksum != "" {
		create.SetChecksumSha256(checksum)
	}
	if silentArgs != "" {
		create.SetSilentArgs(silentArgs)
	}
	if icon != "" {
		create.SetIcon(icon)
	}

	return create.Save(ctx)
}

func (m *Model) UpdateSelfServicePackage(ctx context.Context, id uuid.UUID, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool) (*ent.SelfServicePackage, error) {
	update := m.Client.SelfServicePackage.UpdateOneID(id).
		SetName(name).
		SetPackageType(pkgType).
		SetSourceType(sourceType).
		SetExecutionContext(execContext).
		SetEnabled(enabled)

	if description != "" {
		update.SetDescription(description)
	} else {
		update.ClearDescription()
	}
	if category != "" {
		update.SetCategory(category)
	}
	if version != "" {
		update.SetVersion(version)
	} else {
		update.ClearVersion()
	}
	if sourceURL != "" {
		update.SetSourceURL(sourceURL)
	} else {
		update.ClearSourceURL()
	}
	if filePath != "" {
		update.SetFilePath(filePath)
	}
	if checksum != "" {
		update.SetChecksumSha256(checksum)
	}
	if silentArgs != "" {
		update.SetSilentArgs(silentArgs)
	} else {
		update.ClearSilentArgs()
	}
	if icon != "" {
		update.SetIcon(icon)
	} else {
		update.ClearIcon()
	}

	return update.Save(ctx)
}

func (m *Model) DeleteSelfServicePackage(ctx context.Context, id uuid.UUID) error {
	return m.Client.SelfServicePackage.DeleteOneID(id).Exec(ctx)
}

func (m *Model) GetSelfServicePackageByID(ctx context.Context, id uuid.UUID) (*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Get(ctx, id)
}

func (m *Model) GetAllSelfServicePackages(ctx context.Context) ([]*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Query().Order(ent.Asc(selfservicepackage.FieldName)).All(ctx)
}

func (m *Model) GetSelfServicePackagesByPage(ctx context.Context, p partials.PaginationAndSort, f filters.SelfServicePackageFilter) ([]*ent.SelfServicePackage, error) {
	query := m.Client.SelfServicePackage.Query()

	if f.Search != "" {
		query.Where(selfservicepackage.Or(
			selfservicepackage.NameContainsFold(f.Search),
			selfservicepackage.DescriptionContainsFold(f.Search),
			selfservicepackage.CategoryContainsFold(f.Search),
		))
	}
	if f.Category != "" {
		query.Where(selfservicepackage.CategoryEqualFold(f.Category))
	}
	if f.Type != "" {
		query.Where(selfservicepackage.PackageTypeEQ(selfservicepackage.PackageType(f.Type)))
	}
	if f.Enabled != "" {
		if strings.EqualFold(f.Enabled, "true") || strings.EqualFold(f.Enabled, "enabled") {
			query.Where(selfservicepackage.Enabled(true))
		} else if strings.EqualFold(f.Enabled, "false") || strings.EqualFold(f.Enabled, "disabled") {
			query.Where(selfservicepackage.Enabled(false))
		}
	}

	switch p.SortBy {
	case "name":
		if p.SortOrder == "desc" {
			query = query.Order(ent.Desc(selfservicepackage.FieldName))
		} else {
			query = query.Order(ent.Asc(selfservicepackage.FieldName))
		}
	case "category":
		if p.SortOrder == "desc" {
			query = query.Order(ent.Desc(selfservicepackage.FieldCategory))
		} else {
			query = query.Order(ent.Asc(selfservicepackage.FieldCategory))
		}
	case "version":
		if p.SortOrder == "desc" {
			query = query.Order(ent.Desc(selfservicepackage.FieldVersion))
		} else {
			query = query.Order(ent.Asc(selfservicepackage.FieldVersion))
		}
	case "type":
		if p.SortOrder == "desc" {
			query = query.Order(ent.Desc(selfservicepackage.FieldPackageType))
		} else {
			query = query.Order(ent.Asc(selfservicepackage.FieldPackageType))
		}
	default:
		query = query.Order(ent.Asc(selfservicepackage.FieldName))
	}

	if p.PageSize > 0 {
		query = query.Limit(p.PageSize).Offset((p.CurrentPage - 1) * p.PageSize)
	}

	return query.All(ctx)
}

func (m *Model) CountSelfServicePackages(ctx context.Context, f filters.SelfServicePackageFilter) (int, error) {
	query := m.Client.SelfServicePackage.Query()
	if f.Search != "" {
		query.Where(selfservicepackage.Or(
			selfservicepackage.NameContainsFold(f.Search),
			selfservicepackage.DescriptionContainsFold(f.Search),
			selfservicepackage.CategoryContainsFold(f.Search),
		))
	}
	if f.Category != "" {
		query.Where(selfservicepackage.CategoryEqualFold(f.Category))
	}
	if f.Type != "" {
		query.Where(selfservicepackage.PackageTypeEQ(selfservicepackage.PackageType(f.Type)))
	}
	if f.Enabled != "" {
		if strings.EqualFold(f.Enabled, "true") || strings.EqualFold(f.Enabled, "enabled") {
			query.Where(selfservicepackage.Enabled(true))
		} else if strings.EqualFold(f.Enabled, "false") || strings.EqualFold(f.Enabled, "disabled") {
			query.Where(selfservicepackage.Enabled(false))
		}
	}
	return query.Count(ctx)
}

// CreateSelfServicePackageForTenant creates a package owned by the authorized scope.
// tenantID -1 denotes the global scope.
func (m *Model) CreateSelfServicePackageForTenant(ctx context.Context, tenantID int, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool) (*ent.SelfServicePackage, error) {
	create := m.Client.SelfServicePackage.Create().SetName(name).SetPackageType(pkgType).SetSourceType(sourceType).SetExecutionContext(execContext).SetEnabled(enabled).
		SetDescription(description).SetCategory(category).SetVersion(version).SetSourceURL(sourceURL).SetFilePath(filePath).
		SetChecksumSha256(checksum).SetSilentArgs(silentArgs).SetIcon(icon)
	if tenantID != -1 {
		create.SetTenantID(tenantID)
	}
	return create.Save(ctx)
}

func (m *Model) GetSelfServicePackageForTenant(ctx context.Context, tenantID int, id uuid.UUID) (*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(id), packageTenantPredicate(tenantID)).Only(ctx)
}

func (m *Model) UpdateSelfServicePackageForTenant(ctx context.Context, tenantID int, id uuid.UUID, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool) (*ent.SelfServicePackage, error) {
	pkg, err := m.GetSelfServicePackageForTenant(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return pkg.Update().SetName(name).SetDescription(description).SetCategory(category).SetVersion(version).SetPackageType(pkgType).
		SetSourceType(sourceType).SetSourceURL(sourceURL).SetFilePath(filePath).SetChecksumSha256(checksum).
		SetExecutionContext(execContext).SetSilentArgs(silentArgs).SetIcon(icon).SetEnabled(enabled).Save(ctx)
}

func (m *Model) GetSelfServicePackagesForTenant(ctx context.Context, tenantID int) ([]*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Query().Where(packageTenantPredicate(tenantID)).Order(ent.Asc(selfservicepackage.FieldName)).All(ctx)
}

func (m *Model) CountSelfServicePackagesForTenant(ctx context.Context, tenantID int, f filters.SelfServicePackageFilter) (int, error) {
	query := m.Client.SelfServicePackage.Query().Where(packageTenantPredicate(tenantID))
	applySelfServicePackageFilter(query, f)
	return query.Count(ctx)
}

func (m *Model) GetSelfServicePackagesByPageForTenant(ctx context.Context, tenantID int, p partials.PaginationAndSort, f filters.SelfServicePackageFilter) ([]*ent.SelfServicePackage, error) {
	query := m.Client.SelfServicePackage.Query().Where(packageTenantPredicate(tenantID))
	applySelfServicePackageFilter(query, f)
	if p.PageSize > 0 {
		query.Limit(p.PageSize).Offset((p.CurrentPage - 1) * p.PageSize)
	}
	return query.Order(ent.Asc(selfservicepackage.FieldName)).All(ctx)
}

func applySelfServicePackageFilter(query *ent.SelfServicePackageQuery, f filters.SelfServicePackageFilter) {
	if f.Search != "" {
		query.Where(selfservicepackage.Or(selfservicepackage.NameContainsFold(f.Search), selfservicepackage.DescriptionContainsFold(f.Search), selfservicepackage.CategoryContainsFold(f.Search)))
	}
	if f.Category != "" {
		query.Where(selfservicepackage.CategoryEqualFold(f.Category))
	}
	if f.Type != "" {
		query.Where(selfservicepackage.PackageTypeEQ(selfservicepackage.PackageType(f.Type)))
	}
	if strings.EqualFold(f.Enabled, "true") || strings.EqualFold(f.Enabled, "enabled") {
		query.Where(selfservicepackage.Enabled(true))
	}
	if strings.EqualFold(f.Enabled, "false") || strings.EqualFold(f.Enabled, "disabled") {
		query.Where(selfservicepackage.Enabled(false))
	}
}

func profileTenantPredicate(tenantID int) predicate.Profile {
	if tenantID == -1 {
		return profile.And(profile.Not(profile.HasTenant()), profile.Not(profile.HasSite()))
	}
	return profile.Or(profile.HasTenantWith(tenant.ID(tenantID)), profile.HasSiteWith(site.HasTenantWith(tenant.ID(tenantID))))
}

func (m *Model) GetActiveProfilesForPackageTenant(ctx context.Context, tenantID int) ([]*ent.Profile, error) {
	return m.Client.Profile.Query().Where(profileTenantPredicate(tenantID), profile.Disabled(false)).Order(ent.Asc(profile.FieldName)).All(ctx)
}

// AssignSelfServicePackageToProfile creates one declarative task atomically.
func (m *Model) AssignSelfServicePackageToProfile(ctx context.Context, tenantID, profileID int, packageID uuid.UUID) error {
	tx, err := m.Client.Tx(ctx)
	if err != nil {
		return err
	}
	pkg, err := tx.SelfServicePackage.Query().Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID)).Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	prof, err := tx.Profile.Query().Where(profile.ID(profileID), profileTenantPredicate(tenantID), profile.Disabled(false)).Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	order, err := tx.Task.Query().Where(task.HasProfileWith(profile.ID(prof.ID))).Count(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	create := tx.Task.Create().SetName(pkg.Name).SetProfileID(prof.ID).SetAgentType(task.AgentTypeWindows).
		SetOrder(order + 1).SetPackageBranch(selfServiceTaskMarker + pkg.ID.String())
	switch pkg.PackageType {
	case selfservicepackage.PackageTypeWinget:
		create.SetType(task.TypeWingetInstall).SetPackageID(pkg.SourceURL).SetPackageName(pkg.Name).SetPackageVersion(pkg.Version).SetPackageLatest(pkg.Version == "")
	case selfservicepackage.PackageTypeMsi:
		create.SetType(task.TypeMsiInstall).SetMsiPath(pkg.FilePath).SetMsiFileHash(pkg.ChecksumSha256).SetMsiFileHashAlg(task.MsiFileHashAlgSHA256).SetMsiArguments(pkg.SilentArgs)
	default:
		return rollback(tx, ErrPackageAssignmentUnsupported)
	}
	if _, err := create.Save(ctx); err != nil {
		return rollback(tx, err)
	}
	return tx.Commit()
}

func (m *Model) GetSelfServicePackageProfiles(ctx context.Context, tenantID int, packageID uuid.UUID) ([]*ent.Profile, error) {
	if _, err := m.GetSelfServicePackageForTenant(ctx, tenantID, packageID); err != nil {
		return nil, err
	}
	return m.Client.Profile.Query().Where(profileTenantPredicate(tenantID), profile.HasTasksWith(task.PackageBranchEQ(selfServiceTaskMarker+packageID.String()))).Order(ent.Asc(profile.FieldName)).All(ctx)
}

// DeleteSelfServicePackageForTenant prevents linked deletion and only removes files under managedDir.
func (m *Model) DeleteSelfServicePackageForTenant(ctx context.Context, tenantID int, packageID uuid.UUID, managedDir string) ([]*ent.Profile, error) {
	linked, err := m.GetSelfServicePackageProfiles(ctx, tenantID, packageID)
	if err != nil {
		return nil, err
	}
	if len(linked) > 0 {
		return linked, ErrPackageInUse
	}
	pkg, err := m.GetSelfServicePackageForTenant(ctx, tenantID, packageID)
	if err != nil {
		return nil, err
	}
	var quarantined string
	if pkg.FilePath != "" {
		root, err := filepath.Abs(managedDir)
		if err != nil {
			return nil, err
		}
		path, err := filepath.Abs(pkg.FilePath)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, fmt.Errorf("package file is outside managed directory")
		}
		quarantined = path + ".deleting-" + uuid.NewString()
		if err := os.Rename(path, quarantined); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if _, err := m.Client.SelfServicePackage.Delete().Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID)).Exec(ctx); err != nil {
		if quarantined != "" {
			_ = os.Rename(quarantined, pkg.FilePath)
		}
		return nil, err
	}
	if quarantined != "" {
		_ = os.Remove(quarantined)
	}
	return nil, nil
}
