package models

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/google/uuid"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/agent"
	"github.com/open-uem/ent/predicate"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/site"
	"github.com/open-uem/ent/tenant"
)

// Audience scopes accepted by the Software Catalog forms. The decision is always
// explicit: a package that is enabled but has neither of these is visible to nobody.
const (
	PackageAudienceNone     = "none"
	PackageAudienceAll      = "all"
	PackageAudienceSelected = "selected"
)

var (
	ErrPackageAudienceRequired    = errors.New("a self-service audience decision is required")
	ErrPackageRecipientsEmpty     = errors.New("at least one agent must be selected")
	ErrPackageRecipientInvalid    = errors.New("a selected agent does not belong to this tenant")
	ErrPackageAudienceNeedsTenant = errors.New("a self-service audience cannot be set on a global package")
	ErrPackageZIPNeedsAudience    = errors.New("ZIP packages cannot be assigned to a profile, so they need a self-service audience")
	ErrPackageEXENeedsProfile     = errors.New("an uploaded EXE package needs an exe_install profile assignment before it can have a self-service audience")

	ErrPackageWingetIDRequired  = errors.New("the Winget ID is required for Winget packages")
	ErrPackageWingetIDInvalid   = errors.New("the Winget ID is invalid")
	ErrPackageEXEUploadOnly     = errors.New("EXE packages must be uploaded")
	ErrPackageWingetNoUpload    = errors.New("Winget packages cannot be uploaded or downloaded from a URL")
	ErrPackageHTTPSURLRequired  = errors.New("a valid https:// source URL is required")
	ErrPackageUploadFileMissing = errors.New("an installation file is required for uploaded packages")
)

// PackageAudience is the self-service portal audience of a package.
type PackageAudience struct {
	All          bool
	RecipientIDs []string
}

// Scope returns the form value that describes the audience.
func (a PackageAudience) Scope() string {
	switch {
	case a.All:
		return PackageAudienceAll
	case len(a.RecipientIDs) > 0:
		return PackageAudienceSelected
	default:
		return PackageAudienceNone
	}
}

// ParsePackageAudience validates the explicit audience decision of a form.
// "selected" requires at least one agent, the other scopes drop any recipients.
func ParsePackageAudience(scope string, recipientIDs []string) (PackageAudience, error) {
	switch strings.TrimSpace(scope) {
	case PackageAudienceAll:
		return PackageAudience{All: true}, nil
	case PackageAudienceNone:
		return PackageAudience{}, nil
	case PackageAudienceSelected:
		ids := uniqueRecipientIDs(recipientIDs)
		if len(ids) == 0 {
			return PackageAudience{}, ErrPackageRecipientsEmpty
		}
		return PackageAudience{RecipientIDs: ids}, nil
	default:
		return PackageAudience{}, ErrPackageAudienceRequired
	}
}

func uniqueRecipientIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}

// PackageVisibleToAgent is the portal visibility rule: the package is enabled and
// the audience is the whole tenant or contains the agent.
func PackageVisibleToAgent(enabled, all bool, recipientIDs []string, agentID string) bool {
	if !enabled {
		return false
	}
	if all {
		return true
	}
	for _, id := range recipientIDs {
		if id == agentID {
			return true
		}
	}
	return false
}

// PackageRecipientIDs returns the IDs of the eager-loaded recipients of a package.
func PackageRecipientIDs(pkg *ent.SelfServicePackage) []string {
	ids := make([]string, 0, len(pkg.Edges.Recipients))
	for _, recipient := range pkg.Edges.Recipients {
		ids = append(ids, recipient.ID)
	}
	return ids
}

func portalVisiblePredicate(agentID string) predicate.SelfServicePackage {
	return selfservicepackage.And(
		selfservicepackage.Enabled(true),
		selfservicepackage.Or(
			selfservicepackage.SelfServiceAll(true),
			selfservicepackage.HasRecipientsWith(agent.ID(agentID)),
		),
	)
}

// PortalPackagesForAgent lists the packages of the tenant the portal may show to the agent.
func (m *Model) PortalPackagesForAgent(ctx context.Context, tenantID int, agentID string) ([]*ent.SelfServicePackage, error) {
	return m.Client.SelfServicePackage.Query().
		Where(packageTenantPredicate(tenantID), portalVisiblePredicate(agentID)).
		Order(ent.Asc(selfservicepackage.FieldName)).All(ctx)
}

// AgentCanAccessPortalPackage reports whether the self-service portal channel
// allows the agent to fetch the package. It is independent of profile assignment.
func (m *Model) AgentCanAccessPortalPackage(ctx context.Context, tenantID int, agentID string, packageID uuid.UUID) bool {
	exists, err := m.Client.SelfServicePackage.Query().
		Where(selfservicepackage.ID(packageID), packageTenantPredicate(tenantID), portalVisiblePredicate(agentID)).
		Exist(ctx)
	return err == nil && exists
}

func recipientAgentScope(tenantID int) predicate.Agent {
	if tenantID == -1 {
		return agent.HasSite()
	}
	return agent.HasSiteWith(site.HasTenantWith(tenant.ID(tenantID)))
}

// GetPackageRecipientCandidates lists the enabled agents of the tenant that can be
// selected as recipients, plus the agents that are already selected.
func (m *Model) GetPackageRecipientCandidates(ctx context.Context, tenantID int) ([]*ent.Agent, error) {
	return m.Client.Agent.Query().
		Where(recipientAgentScope(tenantID), agent.AgentStatusEQ(agent.AgentStatusEnabled)).
		Order(ent.Asc(agent.FieldNickname), ent.Asc(agent.FieldHostname)).All(ctx)
}

// ValidatePackageRecipients checks that every recipient is an agent of the tenant scope.
func (m *Model) ValidatePackageRecipients(ctx context.Context, tenantID int, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	count, err := m.Client.Agent.Query().Where(agent.IDIn(ids...), recipientAgentScope(tenantID)).Count(ctx)
	if err != nil {
		return err
	}
	if count != len(ids) {
		return ErrPackageRecipientInvalid
	}
	return nil
}

// ValidateAudienceForPackage applies the catalog rules that depend on the package and
// the scope it lives in. pkgID is uuid.Nil while the package is being created. An
// audience of "nobody" is always allowed except for ZIP, which only the portal can deliver.
func (m *Model) ValidateAudienceForPackage(ctx context.Context, tenantID int, pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, pkgID uuid.UUID, audience PackageAudience) error {
	if audience.Scope() == PackageAudienceNone {
		if pkgType == selfservicepackage.PackageTypeZip {
			return ErrPackageZIPNeedsAudience
		}
		return nil
	}
	if tenantID == -1 {
		return ErrPackageAudienceNeedsTenant
	}
	if pkgType == selfservicepackage.PackageTypeExe && sourceType == selfservicepackage.SourceTypeUpload {
		if pkgID == uuid.Nil || !m.UploadedEXEHasProfileAssignment(ctx, tenantID, pkgID) {
			return ErrPackageEXENeedsProfile
		}
	}
	return nil
}

// SetSelfServicePackageAudience replaces the portal audience of a package of the tenant scope.
func (m *Model) SetSelfServicePackageAudience(ctx context.Context, tenantID int, id uuid.UUID, audience PackageAudience) (*ent.SelfServicePackage, error) {
	pkg, err := m.GetSelfServicePackageForTenant(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if err := m.ValidateAudienceForPackage(ctx, tenantID, pkg.PackageType, pkg.SourceType, pkg.ID, audience); err != nil {
		return nil, err
	}
	if err := m.ValidatePackageRecipients(ctx, tenantID, audience.RecipientIDs); err != nil {
		return nil, err
	}
	return applyAudience(pkg.Update(), audience).Save(ctx)
}

func applyAudience(update *ent.SelfServicePackageUpdateOne, audience PackageAudience) *ent.SelfServicePackageUpdateOne {
	update.SetSelfServiceAll(audience.All).ClearRecipients()
	if len(audience.RecipientIDs) > 0 {
		update.AddRecipientIDs(audience.RecipientIDs...)
	}
	return update
}

// CountEnabledPackagesWithoutAudience reports the enabled packages that nobody can see in
// the self-service portal (fail-closed: self_service_all=false and no recipients). The
// count cannot tell a legacy package from one deliberately set to "nobody". It only
// reads: the audience is never filled in on behalf of an administrator.
func (m *Model) CountEnabledPackagesWithoutAudience(ctx context.Context) (int, error) {
	return m.Client.SelfServicePackage.Query().
		Where(
			selfservicepackage.Enabled(true),
			selfservicepackage.SelfServiceAll(false),
			selfservicepackage.Not(selfservicepackage.HasRecipients()),
		).Count(ctx)
}

var wingetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// ValidatePackageSpec rejects package type and source combinations that cannot be
// installed. hasFile reports whether an installation file is uploaded or already stored.
func ValidatePackageSpec(pkgType selfservicepackage.PackageType, sourceType selfservicepackage.SourceType, sourceURL string, hasFile bool) error {
	sourceURL = strings.TrimSpace(sourceURL)
	switch pkgType {
	case selfservicepackage.PackageTypeWinget:
		if sourceType != selfservicepackage.SourceTypeHTTPS {
			return ErrPackageWingetNoUpload
		}
		if sourceURL == "" {
			return ErrPackageWingetIDRequired
		}
		if !wingetIDPattern.MatchString(sourceURL) {
			return ErrPackageWingetIDInvalid
		}
	case selfservicepackage.PackageTypeExe:
		if sourceType != selfservicepackage.SourceTypeUpload {
			return ErrPackageEXEUploadOnly
		}
		if !hasFile {
			return ErrPackageUploadFileMissing
		}
	default:
		switch sourceType {
		case selfservicepackage.SourceTypeUpload:
			if !hasFile {
				return ErrPackageUploadFileMissing
			}
		case selfservicepackage.SourceTypeHTTPS:
			if !validHTTPSPackageURL(sourceURL) {
				return ErrPackageHTTPSURLRequired
			}
		}
	}
	return nil
}

func validHTTPSPackageURL(value string) bool {
	return validPackageURL(value) && strings.HasPrefix(strings.ToLower(value), "https://")
}
