package models

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/certificate"
	"github.com/open-uem/ent/predicate"
	"github.com/open-uem/ent/profile"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/site"
	"github.com/open-uem/ent/tag"
	"github.com/open-uem/ent/task"
	"github.com/open-uem/ent/tenant"
	"github.com/open-uem/openuem-console/internal/views/filters"
	"github.com/open-uem/openuem-console/internal/views/partials"
)

func (m *Model) AuthenticatePackageAgent(ctx context.Context, serial int64) (string, int, error) {
	cert, err := m.Client.Certificate.Query().Where(certificate.ID(serial), certificate.TypeEQ(certificate.TypeAgent), certificate.ExpiryGT(time.Now())).Only(ctx)
	if err != nil {
		return "", 0, err
	}

	endpoint, err := m.agentForPackageCertificate(ctx, cert)
	if err != nil {
		return "", 0, err
	}
	if len(endpoint.Edges.Site) != 1 || endpoint.Edges.Site[0].Edges.Tenant == nil {
		return "", 0, errors.New("agent tenant scope is invalid")
	}
	return endpoint.ID, endpoint.Edges.Site[0].Edges.Tenant.ID, nil
}

// agentForPackageCertificate resolves an enabled agent from an agent
// certificate. Certificates issued by the worker are stored without the
// certificate UID (see openuem-worker cert-manager), so when the UID is empty
// the agent is resolved from the certificate description, which the worker
// writes as "<hostname>.<domain> agent certificate".
func (m *Model) agentForPackageCertificate(ctx context.Context, cert *ent.Certificate) (*ent.Agent, error) {
	if cert == nil {
		return nil, errors.New("agent certificate is required")
	}

	withTenant := func(q *ent.AgentQuery) *ent.AgentQuery {
		return q.WithSite(func(q *ent.SiteQuery) { q.WithTenant() })
	}

	if cert.UID != "" {
		return withTenant(m.Client.Agent.Query().
			Where(agent.AgentStatusEQ(agent.AgentStatusEnabled), agent.ID(cert.UID))).Only(ctx)
	}

	hostnames := certificateAgentHostnames(cert.Description)
	if len(hostnames) == 0 {
		return nil, fmt.Errorf("agent certificate %d has no agent hostname", cert.ID)
	}

	// The full hostname is authoritative across every agent status and tenant:
	// if it has an owner the certificate belongs to that agent only. A matching
	// disabled agent must reject the request; it must never fall through to the
	// short hostname, which could resolve an enabled agent of another tenant.
	owners, err := withTenant(m.Client.Agent.Query().Where(agent.HostnameEqualFold(hostnames[0]))).All(ctx)
	if err != nil {
		return nil, err
	}
	if len(owners) > 0 {
		if len(owners) > 1 {
			return nil, fmt.Errorf("agent certificate owner is ambiguous: %d agents use hostname %q", len(owners), hostnames[0])
		}
		if owners[0].AgentStatus != agent.AgentStatusEnabled {
			return nil, fmt.Errorf("agent %q for certificate %d is %s", hostnames[0], cert.ID, owners[0].AgentStatus)
		}
		return owners[0], nil
	}

	// Without a full hostname owner, fall back to the short hostname only when
	// it identifies exactly one agent in the whole installation, regardless of
	// tenant or status.
	if len(hostnames) < 2 {
		return nil, fmt.Errorf("agent certificate %d is not associated with an agent", cert.ID)
	}
	owners, err = withTenant(m.Client.Agent.Query().Where(agent.HostnameEqualFold(hostnames[1]))).All(ctx)
	if err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		return nil, fmt.Errorf("agent certificate %d is not associated with an agent", cert.ID)
	}
	if len(owners) > 1 {
		return nil, fmt.Errorf("agent certificate owner is ambiguous: %d agents use hostname %q", len(owners), hostnames[1])
	}
	if owners[0].AgentStatus != agent.AgentStatusEnabled {
		return nil, fmt.Errorf("agent %q for certificate %d is %s", hostnames[1], cert.ID, owners[0].AgentStatus)
	}
	return owners[0], nil
}

// certificateAgentHostnames returns the hostname candidates encoded in the
// worker generated certificate description ("<dnsname> agent certificate").
func certificateAgentHostnames(description string) []string {
	const suffix = " agent certificate"
	if !strings.HasSuffix(description, suffix) {
		return nil
	}
	dnsName := strings.TrimSuffix(description, suffix)
	if dnsName == "" {
		return nil
	}
	candidates := []string{dnsName}
	if idx := strings.IndexByte(dnsName, '.'); idx > 0 {
		candidates = append(candidates, dnsName[:idx])
	}
	return candidates
}

// AgentCanDownloadSelfServicePackage is the profile channel only: the package must be
// linked to a task of an applicable profile. The portal channel (audience) is checked
// separately by AgentCanAccessPortalPackage; both are independent.
func (m *Model) AgentCanDownloadSelfServicePackage(ctx context.Context, agentID string, tenantID int, packageID uuid.UUID) bool {
	return m.agentCanDownloadPackage(ctx, agentID, tenantID, packageID, false, false)
}

func (m *Model) AgentCanDownloadUploadedEXE(ctx context.Context, agentID string, tenantID int, packageID uuid.UUID, global bool) bool {
	return m.agentCanDownloadPackage(ctx, agentID, tenantID, packageID, true, global)
}

// UploadedEXEHasProfileAssignment reports whether an uploaded EXE package is
// linked to an exe_install task of any profile in the tenant scope (-1 means
// global profiles). It ignores disabled flags and the agent, so callers can
// tell "not assigned anywhere" apart from "not applicable to this agent".
func (m *Model) UploadedEXEHasProfileAssignment(ctx context.Context, tenantID int, packageID uuid.UUID) bool {
	exists, err := m.Client.Profile.Query().Where(
		profileTenantPredicate(tenantID),
		profile.HasTasksWith(task.HasSelfServicePackageWith(selfservicepackage.ID(packageID)), task.TypeEQ(task.TypeExeInstall)),
	).Exist(ctx)
	return err == nil && exists
}

func (m *Model) agentCanDownloadPackage(ctx context.Context, agentID string, tenantID int, packageID uuid.UUID, uploadedEXE, global bool) bool {
	endpoint, err := m.Client.Agent.Query().Where(agent.ID(agentID), agent.HasSiteWith(site.HasTenantWith(tenant.ID(tenantID)))).WithSite().WithTags().Only(ctx)
	if err != nil || len(endpoint.Edges.Site) != 1 {
		return false
	}
	tagIDs := make([]int, 0, len(endpoint.Edges.Tags))
	for _, endpointTag := range endpoint.Edges.Tags {
		tagIDs = append(tagIDs, endpointTag.ID)
	}
	scope := profileTenantPredicate(tenantID)
	linked := task.HasSelfServicePackageWith(selfservicepackage.ID(packageID))
	if uploadedEXE {
		if global {
			scope = profileTenantPredicate(-1)
		} else {
			scope = profile.Or(
				profile.And(profile.Not(profile.HasSite()), profile.HasTenantWith(tenant.ID(tenantID))),
				profile.HasSiteWith(site.ID(endpoint.Edges.Site[0].ID)),
			)
		}
		linked = task.And(linked, task.TypeEQ(task.TypeExeInstall), task.Disabled(false))
	}
	applicable := profile.And(scope, profile.Disabled(false), profile.HasTasksWith(linked))
	if len(tagIDs) > 0 {
		applicable = profile.And(applicable, profile.Or(profile.ApplyToAll(true), profile.HasTagsWith(tag.IDIn(tagIDs...))))
	} else {
		applicable = profile.And(applicable, profile.ApplyToAll(true))
	}
	exists, err := m.Client.Profile.Query().Where(applicable).Exist(ctx)
	return err == nil && exists
}

var (
	ErrPackageAssignmentUnsupported = errors.New("package type cannot be represented by a profile task")
	ErrPackageInUse                 = errors.New("package is assigned to one or more profiles")
	ErrPackageAlreadyAssigned       = errors.New("package is already assigned to this profile")
	ErrPackageSourceMissing         = errors.New("package source is required")
	ErrPackageSourceInvalid         = errors.New("package source URL is invalid")
)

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
// tenantID -1 denotes the global scope. An optional audience sets the portal
// recipients; without one the package is visible to nobody until a decision is made.
func (m *Model) CreateSelfServicePackageForTenant(ctx context.Context, tenantID int, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool, audience ...PackageAudience) (*ent.SelfServicePackage, error) {
	if len(audience) == 1 {
		if err := m.ValidateAudienceForPackage(ctx, tenantID, pkgType, sourceType, uuid.Nil, audience[0]); err != nil {
			return nil, err
		}
	}
	create := m.Client.SelfServicePackage.Create().SetName(name).SetPackageType(pkgType).SetSourceType(sourceType).SetExecutionContext(execContext).SetEnabled(enabled).
		SetDescription(description).SetCategory(category).SetVersion(version).SetSourceURL(sourceURL).SetFilePath(filePath).
		SetChecksumSha256(checksum).SetSilentArgs(silentArgs).SetIcon(icon)
	if tenantID != -1 {
		create.SetTenantID(tenantID)
	}
	if len(audience) == 1 {
		if err := m.ValidatePackageRecipients(ctx, tenantID, audience[0].RecipientIDs); err != nil {
			return nil, err
		}
		create.SetSelfServiceAll(audience[0].All).AddRecipientIDs(audience[0].RecipientIDs...)
	}
	return create.Save(ctx)
}

func (m *Model) GetSelfServicePackageForTenant(ctx context.Context, tenantID int, id uuid.UUID) (*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Query().Where(selfservicepackage.ID(id), packageTenantPredicate(tenantID)).Only(ctx)
}

// UpdateSelfServicePackageForTenant updates a package of the authorized scope. An optional
// audience replaces the portal recipients; without one the audience is left untouched.
func (m *Model) UpdateSelfServicePackageForTenant(ctx context.Context, tenantID int, id uuid.UUID, name, description, category, version string, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL, filePath, checksum string, execContext selfservicepackage.ExecutionContext, silentArgs, icon string, enabled bool, audience ...PackageAudience) (*ent.SelfServicePackage, error) {
	pkg, err := m.GetSelfServicePackageForTenant(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if len(audience) == 1 {
		if err := m.ValidateAudienceForPackage(ctx, tenantID, pkgType, sourceType, id, audience[0]); err != nil {
			return nil, err
		}
	}
	update := pkg.Update().SetName(name).SetDescription(description).SetCategory(category).SetVersion(version).SetPackageType(pkgType).
		SetSourceType(sourceType).SetSourceURL(sourceURL).SetFilePath(filePath).SetChecksumSha256(checksum).
		SetExecutionContext(execContext).SetSilentArgs(silentArgs).SetIcon(icon).SetEnabled(enabled)
	if len(audience) == 1 {
		if err := m.ValidatePackageRecipients(ctx, tenantID, audience[0].RecipientIDs); err != nil {
			return nil, err
		}
		applyAudience(update, audience[0])
	}
	return update.Save(ctx)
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
	query := m.Client.SelfServicePackage.Query().Where(packageTenantPredicate(tenantID)).WithRecipients(func(q *ent.AgentQuery) {
		q.Order(ent.Asc(agent.FieldNickname), ent.Asc(agent.FieldHostname))
	})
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
func (m *Model) lockPackageQuery(query *ent.SelfServicePackageQuery) *ent.SelfServicePackageQuery {
	if m.Dialect == dialect.Postgres {
		query.Modify(func(selector *entsql.Selector) { applyPackageRowLock(selector, m.Dialect) })
	}
	return query
}

func applyPackageRowLock(selector *entsql.Selector, databaseDialect string) {
	if databaseDialect == dialect.Postgres {
		selector.ForUpdate()
	}
}

func validPackageURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func (m *Model) AssignSelfServicePackageToProfile(ctx context.Context, tenantID, profileID int, packageID uuid.UUID, exe ...EXEProfileDetection) error {
	tx, err := m.Client.Tx(ctx)
	if err != nil {
		return err
	}
	pkg, err := m.lockPackageQuery(tx.SelfServicePackage.Query().Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID))).Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	scope := profileTenantPredicate(tenantID)
	if pkg.PackageType == selfservicepackage.PackageTypeExe {
		var siteID int
		if len(exe) == 1 {
			siteID = exe[0].siteID
		}
		scope = exeProfileScope(tenantID, siteID)
	}
	prof, err := tx.Profile.Query().Where(profile.ID(profileID), scope, profile.Disabled(false)).Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	order, err := tx.Task.Query().Where(task.HasProfileWith(profile.ID(prof.ID))).Count(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	create := tx.Task.Create().SetName(pkg.Name).SetProfileID(prof.ID).SetAgentType(task.AgentTypeWindows).
		SetOrder(order + 1).SetSelfServicePackageID(pkg.ID)
	if exists, err := tx.Task.Query().Where(task.HasProfileWith(profile.ID(prof.ID)), task.HasSelfServicePackageWith(selfservicepackage.ID(pkg.ID))).Exist(ctx); err != nil {
		return rollback(tx, err)
	} else if exists {
		return rollback(tx, ErrPackageAlreadyAssigned)
	}
	switch pkg.PackageType {
	case selfservicepackage.PackageTypeWinget:
		if strings.TrimSpace(pkg.SourceURL) == "" {
			return rollback(tx, ErrPackageSourceMissing)
		}
		create.SetType(task.TypeWingetInstall).SetPackageID(pkg.SourceURL).SetPackageName(pkg.Name).SetPackageVersion(pkg.Version).SetPackageLatest(pkg.Version == "")
	case selfservicepackage.PackageTypeExe:
		if len(exe) != 1 {
			return rollback(tx, ErrPackageAssignmentUnsupported)
		}
		detection, err := exe[0].validated()
		if err != nil {
			return rollback(tx, err)
		}
		size, err := uploadedEXESize(pkg)
		if err != nil {
			return rollback(tx, err)
		}
		create.SetType(task.TypeExeInstall).SetExeDetectionName(detection.Name).
			SetExeDetectionVersion(detection.Version).SetExeSize(size).SetTimeout(detection.Timeout)
	case selfservicepackage.PackageTypeMsi:
		msiURL := pkg.SourceURL
		uploaded := pkg.SourceType == selfservicepackage.SourceTypeUpload
		if uploaded {
			if pkg.FilePath == "" || len(pkg.ChecksumSha256) != 64 {
				return rollback(tx, ErrPackageSourceMissing)
			}
			msiURL = "uploaded-msi:" + pkg.ID.String()
		}
		if strings.TrimSpace(msiURL) == "" {
			return rollback(tx, ErrPackageSourceMissing)
		}
		if !uploaded && !validPackageURL(msiURL) {
			return rollback(tx, ErrPackageSourceInvalid)
		}
		create.SetType(task.TypeMsiInstall).SetMsiPath(msiURL).SetMsiArguments(pkg.SilentArgs)
	default:
		return rollback(tx, ErrPackageAssignmentUnsupported)
	}
	if _, err := create.Save(ctx); err != nil {
		return rollback(tx, err)
	}
	return tx.Commit()
}

func (m *Model) GetSelfServicePackageProfiles(ctx context.Context, tenantID int, packageID uuid.UUID) ([]*ent.Profile, error) {
	pkg, err := m.GetSelfServicePackageForTenant(ctx, tenantID, packageID)
	if err != nil {
		return nil, err
	}
	return m.Client.Profile.Query().Where(profileTenantPredicate(tenantID), profile.HasTasksWith(packageTaskPredicate(pkg))).Order(ent.Asc(profile.FieldName)).All(ctx)
}

// GetSelfServicePackageProfilesBatch loads all linked profiles in one task query.
// Legacy MSI/WinGet tasks are included until existing installations are backfilled.
func (m *Model) GetSelfServicePackageProfilesBatch(ctx context.Context, tenantID int, packages []*ent.SelfServicePackage) (map[uuid.UUID][]*ent.Profile, error) {
	result := make(map[uuid.UUID][]*ent.Profile, len(packages))
	if len(packages) == 0 {
		return result, nil
	}
	predicates := make([]predicate.Task, 0, len(packages))
	for _, pkg := range packages {
		result[pkg.ID] = nil
		predicates = append(predicates, packageTaskPredicate(pkg))
	}
	linkedTasks, err := m.Client.Task.Query().Where(task.HasProfileWith(profileTenantPredicate(tenantID)), task.Or(predicates...)).WithProfile().WithSelfServicePackage().All(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[uuid.UUID]map[int]bool, len(packages))
	for _, linkedTask := range linkedTasks {
		prof := linkedTask.Edges.Profile
		if prof == nil {
			continue
		}
		for _, pkg := range packages {
			matches := linkedTask.Edges.SelfServicePackage != nil && linkedTask.Edges.SelfServicePackage.ID == pkg.ID
			if !matches && pkg.PackageType == selfservicepackage.PackageTypeMsi {
				matches = linkedTask.Type == task.TypeMsiInstall && pkg.FilePath != "" && linkedTask.MsiPath == pkg.FilePath
			}
			if !matches && pkg.PackageType == selfservicepackage.PackageTypeWinget {
				matches = linkedTask.Type == task.TypeWingetInstall && pkg.SourceURL != "" && linkedTask.PackageID == pkg.SourceURL
			}
			if matches {
				if seen[pkg.ID] == nil {
					seen[pkg.ID] = map[int]bool{}
				}
				if !seen[pkg.ID][prof.ID] {
					result[pkg.ID] = append(result[pkg.ID], prof)
					seen[pkg.ID][prof.ID] = true
				}
			}
		}
	}
	return result, nil
}

func packageTaskPredicate(pkg *ent.SelfServicePackage) predicate.Task {
	linked := task.HasSelfServicePackageWith(selfservicepackage.ID(pkg.ID))
	legacy := legacyPackageTaskPredicate(pkg)
	if legacy != nil {
		return task.Or(linked, legacy)
	}
	return linked
}

func legacyPackageTaskPredicate(pkg *ent.SelfServicePackage) predicate.Task {
	switch pkg.PackageType {
	case selfservicepackage.PackageTypeMsi:
		if pkg.FilePath != "" {
			return task.And(task.TypeEQ(task.TypeMsiInstall), task.MsiPathEQ(pkg.FilePath))
		}
	case selfservicepackage.PackageTypeWinget:
		if pkg.SourceURL != "" {
			return task.And(task.TypeEQ(task.TypeWingetInstall), task.PackageIDEQ(pkg.SourceURL))
		}
	}
	return nil
}

func CanonicalManagedPackageFile(managedDir, candidate string) (string, error) {
	root, err := filepath.Abs(managedDir)
	if err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", fmt.Errorf("managed package directory is not a real directory")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	path, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("package file is not a regular file")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("package file is outside managed directory")
	}
	return resolved, nil
}

func (m *Model) restoreQuarantinedPackage(quarantined, canonicalPath string, cause error) error {
	restore := os.Rename
	if m.RestorePackageFile != nil {
		restore = m.RestorePackageFile
	}
	if err := restore(quarantined, canonicalPath); err != nil {
		return errors.Join(cause, fmt.Errorf("restore quarantined package %q: %w", quarantined, err))
	}
	return cause
}

// DeleteSelfServicePackageForTenant prevents linked deletion and only removes files under managedDir.
func (m *Model) DeleteSelfServicePackageForTenant(ctx context.Context, tenantID int, packageID uuid.UUID, managedDir string) ([]*ent.Profile, error) {
	tx, err := m.Client.Tx(ctx)
	if err != nil {
		return nil, err
	}
	pkg, err := m.lockPackageQuery(tx.SelfServicePackage.Query().Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID))).Only(ctx)
	if err != nil {
		return nil, rollback(tx, err)
	}
	linked, err := tx.Profile.Query().Where(profileTenantPredicate(tenantID), profile.HasTasksWith(packageTaskPredicate(pkg))).Order(ent.Asc(profile.FieldName)).All(ctx)
	if err != nil {
		return nil, rollback(tx, err)
	}
	linkedTask := task.HasSelfServicePackageWith(selfservicepackage.ID(pkg.ID))
	allRelated := linkedTask
	if legacy := legacyPackageTaskPredicate(pkg); legacy != nil {
		allRelated = task.Or(linkedTask, task.And(task.HasProfileWith(profileTenantPredicate(tenantID)), legacy))
	}
	inUse, err := tx.Task.Query().Where(allRelated).Exist(ctx)
	if err != nil {
		return nil, rollback(tx, err)
	}
	if inUse {
		return linked, rollback(tx, ErrPackageInUse)
	}
	var quarantined string
	var canonicalPath string
	if pkg.FilePath != "" {
		// A package file that is already gone must not block the deletion of its
		// record. Only "does not exist" is tolerated: a symlink, a path outside
		// the managed directory or any other error on an existing file still fails.
		path, err := CanonicalManagedPackageFile(managedDir, pkg.FilePath)
		switch {
		case err == nil:
			canonicalPath = path
			quarantined = canonicalPath + ".deleting-" + uuid.NewString()
			if err := os.Rename(path, quarantined); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return nil, rollback(tx, err)
				}
				// Removed between the check and the rename: nothing to restore.
				quarantined = ""
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return nil, rollback(tx, err)
		}
	}
	if m.BeforePackageDelete != nil {
		if err := m.BeforePackageDelete(); err != nil {
			if quarantined != "" {
				err = m.restoreQuarantinedPackage(quarantined, canonicalPath, err)
			}
			return nil, rollback(tx, err)
		}
	}
	if _, err := tx.SelfServicePackage.Delete().Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID)).Exec(ctx); err != nil {
		if quarantined != "" {
			err = m.restoreQuarantinedPackage(quarantined, canonicalPath, err)
		}
		return nil, rollback(tx, err)
	}
	if m.BeforePackageCommit != nil {
		if err := m.BeforePackageCommit(); err != nil {
			if quarantined != "" {
				err = m.restoreQuarantinedPackage(quarantined, canonicalPath, err)
			}
			return nil, rollback(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		if quarantined != "" {
			err = m.restoreQuarantinedPackage(quarantined, canonicalPath, err)
		}
		return nil, err
	}
	if quarantined != "" {
		_ = os.Remove(quarantined)
	}
	return nil, nil
}

var ErrEXEProfileDetection = errors.New("an exact uninstall registry name and version and a valid timeout are required")

type EXEProfileDetection struct {
	Name    string
	Version string
	Timeout int
	siteID  int
}

func (d EXEProfileDetection) WithSite(siteID int) EXEProfileDetection {
	d.siteID = siteID
	return d
}

func (d EXEProfileDetection) validated() (EXEProfileDetection, error) {
	d.Name = strings.TrimSpace(d.Name)
	d.Version = strings.TrimSpace(d.Version)
	if d.Name == "" || d.Version == "" || d.Timeout < 0 || d.Timeout > 86400 {
		return d, ErrEXEProfileDetection
	}
	return d, nil
}

func uploadedEXESize(pkg *ent.SelfServicePackage) (int64, error) {
	if pkg.PackageType != selfservicepackage.PackageTypeExe || pkg.SourceType != selfservicepackage.SourceTypeUpload || !pkg.Enabled {
		return 0, ErrPackageAssignmentUnsupported
	}
	hash, err := hex.DecodeString(pkg.ChecksumSha256)
	if err != nil || len(hash) != sha256.Size || pkg.FilePath == "" {
		return 0, ErrPackageSourceMissing
	}
	info, err := os.Stat(pkg.FilePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return 0, ErrPackageSourceMissing
	}
	return info.Size(), nil
}

func exeProfileScope(tenantID, siteID int) predicate.Profile {
	if tenantID == -1 {
		return profileTenantPredicate(-1)
	}
	if siteID > 0 {
		return profile.HasSiteWith(site.ID(siteID), site.HasTenantWith(tenant.ID(tenantID)))
	}
	return profile.Or(
		profile.And(profile.Not(profile.HasSite()), profile.HasTenantWith(tenant.ID(tenantID))),
		profile.HasSiteWith(site.HasTenantWith(tenant.ID(tenantID))),
	)
}

func (m *Model) GetEXEProfileTask(ctx context.Context, tenantID, siteID, taskID int) (*ent.Task, error) {
	return m.Client.Task.Query().Where(task.ID(taskID), task.TypeEQ(task.TypeExeInstall),
		task.HasProfileWith(exeProfileScope(tenantID, siteID))).WithProfile().WithSelfServicePackage().Only(ctx)
}

func (m *Model) UpdateEXEProfileTask(ctx context.Context, tenantID, taskID int, description string, detection EXEProfileDetection) error {
	detection, err := detection.validated()
	if err != nil {
		return err
	}
	if strings.TrimSpace(description) == "" {
		return errors.New("task description is required")
	}
	tx, err := m.Client.Tx(ctx)
	if err != nil {
		return err
	}
	scope := []predicate.Task{task.TypeEQ(task.TypeExeInstall), task.HasProfileWith(exeProfileScope(tenantID, detection.siteID))}
	current, err := tx.Task.Query().Where(append(scope, task.ID(taskID))...).WithSelfServicePackage().Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	if current.Edges.SelfServicePackage == nil {
		return rollback(tx, ErrPackageSourceMissing)
	}
	pkg, err := m.lockPackageQuery(tx.SelfServicePackage.Query().Where(selfservicepackage.ID(current.Edges.SelfServicePackage.ID), packageTenantPredicate(tenantID))).Only(ctx)
	if err != nil {
		return rollback(tx, err)
	}
	size, err := uploadedEXESize(pkg)
	if err != nil {
		return rollback(tx, err)
	}
	if err := tx.Task.UpdateOneID(taskID).Where(scope...).SetName(description).SetExeDetectionName(detection.Name).
		SetExeDetectionVersion(detection.Version).SetExeSize(size).SetTimeout(detection.Timeout).AddVersion(1).Exec(ctx); err != nil {
		return rollback(tx, err)
	}
	return tx.Commit()
}
