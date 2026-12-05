package handlers

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/invopop/ctxi18n/i18n"
	"github.com/labstack/echo/v4"
	"github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/icons"
	"github.com/open-uem/openuem-console/internal/models"
	"github.com/open-uem/openuem-console/internal/views/filters"
	"github.com/open-uem/openuem-console/internal/views/packages_views"
	"github.com/open-uem/openuem-console/internal/views/partials"
	"github.com/open-uem/utils"
)

func packageTenantID(commonInfo *partials.CommonInfo) (int, error) {
	return strconv.Atoi(commonInfo.TenantID)
}

type SelfServiceNotification struct {
	Action     string    `json:"action"`
	PackageID  string    `json:"package_id,omitempty"`
	ConsoleURL string    `json:"console_url,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

type packageRequestIdentity struct {
	Session  bool
	AgentID  string
	TenantID int
}

func (h *Handler) getPackagesDir() string {
	baseDir := h.DownloadDir
	if baseDir == "" {
		baseDir = filepath.Join(os.TempDir(), "openuem")
	}
	dir := filepath.Join(filepath.Dir(baseDir), "packages")
	_ = os.MkdirAll(dir, 0750)
	return dir
}

func (h *Handler) getConsoleURL() string {
	if h.ReverseProxyServer != "" {
		url := h.ReverseProxyServer
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			url = "https://" + url
		}
		return strings.TrimSuffix(url, "/")
	}
	server := h.ServerName
	if server == "" {
		server = "localhost"
	}
	port := h.ConsolePort
	if port == "" {
		port = "8080"
	}
	return fmt.Sprintf("https://%s:%s", server, port)
}

func (h *Handler) notifySelfServiceUpdate(action string, packageID string) {
	if h.NATSConnection == nil || !h.NATSConnection.IsConnected() {
		return
	}
	msg := SelfServiceNotification{
		Action:     action,
		PackageID:  packageID,
		ConsoleURL: h.getConsoleURL(),
		Timestamp:  time.Now().UTC(),
	}
	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("[ERROR]: could not marshal selfservice notification: %v", err)
		return
	}
	if err := h.NATSConnection.Publish("agent.selfservice.update", data); err != nil {
		log.Printf("[ERROR]: could not publish selfservice update to NATS: %v", err)
	}
}

func (h *Handler) authenticatePackageRequest(c echo.Context) (*packageRequestIdentity, bool) {
	// 1. Check Console Session
	if h.SessionManager != nil && h.SessionManager.Manager != nil {
		uid := h.SessionManager.Manager.GetString(c.Request().Context(), "uid")
		if uid != "" {
			if user, err := h.Model.GetUserById(uid); err == nil && user != nil {
				// A console session is scoped to the tenant selected in the URL
				// (the same way GetCommonInfo scopes every other view). Falling
				// back to the default tenant only when no tenant is requested
				// keeps links from a tenant page pointing at that tenant.
				tenantID := 0
				if rawTenant := c.QueryParam("tenant"); rawTenant != "" {
					if parsed, parseErr := strconv.Atoi(rawTenant); parseErr == nil && parsed > 0 {
						tenantID = parsed
					}
				}
				if tenantID == 0 {
					tenant, err := h.Model.GetDefaultTenant()
					if err != nil {
						return nil, false
					}
					tenantID = tenant.ID
				}
				return &packageRequestIdentity{Session: true, TenantID: tenantID}, true
			}
		}
	}

	// 2. Check mTLS peer certificate
	if h.CACertPath == "" || c.Request().TLS == nil || len(c.Request().TLS.PeerCertificates) == 0 {
		return nil, false
	}
	cert := c.Request().TLS.PeerCertificates[0]
	caCert, err := utils.ReadPEMCertificate(h.CACertPath)
	if err != nil || caCert == nil {
		return nil, false
	}
	trustedCAPool := x509.NewCertPool()
	trustedCAPool.AddCert(caCert)
	// Agent certificates are issued by the worker with the ServerAuth extended
	// key usage (the certificate also secures the agent services), so both
	// usages must be accepted for the mTLS package API.
	verifyOptions := x509.VerifyOptions{
		Roots:     trustedCAPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if _, err := cert.Verify(verifyOptions); err != nil {
		c.Logger().Warnf("package API: client certificate %d verification failed: %v", cert.SerialNumber, err)
		return nil, false
	}
	agentID, tenantID, err := h.Model.AuthenticatePackageAgent(c.Request().Context(), cert.SerialNumber.Int64())
	if err != nil {
		c.Logger().Warnf("package API: agent certificate %d rejected: %v", cert.SerialNumber, err)
		return nil, false
	}
	return &packageRequestIdentity{AgentID: agentID, TenantID: tenantID}, true
}

func (h *Handler) Packages(c echo.Context) error {

	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}

	itemsPerPage, err := h.Model.GetDefaultItemsPerPage()
	if err != nil {
		itemsPerPage = 10
	}

	p := partials.NewPaginationAndSort(itemsPerPage)
	p.GetPaginationAndSortParams(c.FormValue("page"), c.FormValue("pageSize"), c.FormValue("sortBy"), c.FormValue("sortOrder"), c.FormValue("currentSortBy"), itemsPerPage)

	f := filters.SelfServicePackageFilter{
		Search:   c.FormValue("search"),
		Category: c.FormValue("category"),
		Type:     c.FormValue("type"),
		Enabled:  c.FormValue("enabled"),
	}

	p.NItems, err = h.Model.CountSelfServicePackagesForTenant(c.Request().Context(), tenantID, f)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(err.Error(), false))
	}

	pkgs, err := h.Model.GetSelfServicePackagesByPageForTenant(c.Request().Context(), tenantID, p, f)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(err.Error(), false))
	}
	profiles, err := h.Model.GetActiveProfilesForPackageTenant(c.Request().Context(), tenantID)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(err.Error(), false))
	}
	linkedProfiles, err := h.Model.GetSelfServicePackageProfilesBatch(c.Request().Context(), tenantID, pkgs)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(err.Error(), false))
	}

	for _, pkg := range pkgs {
		if resolved := icons.ResolveIconURL(pkg.Icon, pkg.Name); resolved != "" {
			pkg.Icon = resolved
		}
	}

	catalog, err := h.packageCatalogData(c, tenantID, pkgs)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(err.Error(), false))
	}

	return RenderView(c, packages_views.PackagesIndex(" | Software", packages_views.Packages(c, p, f, pkgs, profiles, linkedProfiles, catalog, itemsPerPage, commonInfo), commonInfo))
}

// packageCatalogData gathers what the Software Catalog needs besides the packages:
// the selectable agents (including recipients that are no longer enabled, so saving
// does not silently drop them) and whether each uploaded file is still on disk.
func (h *Handler) packageCatalogData(c echo.Context, tenantID int, pkgs []*ent.SelfServicePackage) (packages_views.CatalogData, error) {
	agents, err := h.Model.GetPackageRecipientCandidates(c.Request().Context(), tenantID)
	if err != nil {
		return packages_views.CatalogData{}, err
	}
	known := make(map[string]bool, len(agents))
	for _, a := range agents {
		known[a.ID] = true
	}
	files := make(map[uuid.UUID]bool, len(pkgs))
	for _, pkg := range pkgs {
		for _, recipient := range pkg.Edges.Recipients {
			if !known[recipient.ID] {
				known[recipient.ID] = true
				agents = append(agents, recipient)
			}
		}
		if pkg.SourceType == selfservicepackage.SourceTypeUpload && pkg.FilePath != "" {
			if path, err := models.CanonicalManagedPackageFile(h.getPackagesDir(), pkg.FilePath); err == nil && path != "" {
				files[pkg.ID] = true
			}
		}
	}
	return packages_views.CatalogData{Agents: agents, FileAvailable: files}, nil
}

// packageAudienceFromForm reads the explicit self-service decision of a form. The
// returned message is empty when the decision is valid.
func (h *Handler) packageAudienceFromForm(c echo.Context) (models.PackageAudience, string) {
	params, _ := c.FormParams()
	audience, err := models.ParsePackageAudience(c.FormValue("self_service_scope"), params["recipients"])
	if err != nil {
		return audience, h.packageErrorMessage(c, err)
	}
	return audience, ""
}

// isAudienceError reports the validation failures of an audience decision.
func isAudienceError(err error) bool {
	return errors.Is(err, models.ErrPackageRecipientInvalid) ||
		errors.Is(err, models.ErrPackageAudienceNeedsTenant) ||
		errors.Is(err, models.ErrPackageZIPNeedsAudience) ||
		errors.Is(err, models.ErrPackageEXENeedsProfile)
}

// packageErrorMessage translates catalog validation errors for the modals.
func (h *Handler) packageErrorMessage(c echo.Context, err error) string {
	ctx := c.Request().Context()
	switch {
	case errors.Is(err, models.ErrPackageAudienceRequired):
		return i18n.T(ctx, "packages.err_audience_required", i18n.Default("Choose who can see this package in the self-service portal"))
	case errors.Is(err, models.ErrPackageRecipientsEmpty):
		return i18n.T(ctx, "packages.err_recipients_empty", i18n.Default("Select at least one agent"))
	case errors.Is(err, models.ErrPackageRecipientInvalid):
		return i18n.T(ctx, "packages.err_recipient_invalid", i18n.Default("A selected agent is not available in this organization"))
	case errors.Is(err, models.ErrPackageAudienceNeedsTenant):
		return i18n.T(ctx, "packages.err_audience_global", i18n.Default("Select a tenant first: a global package cannot be offered to all or selected agents"))
	case errors.Is(err, models.ErrPackageZIPNeedsAudience):
		return i18n.T(ctx, "packages.err_zip_audience", i18n.Default("ZIP/script packages cannot be assigned to a profile, so they need a self-service audience"))
	case errors.Is(err, models.ErrPackageEXENeedsProfile):
		return i18n.T(ctx, "packages.err_exe_profile", i18n.Default("An uploaded EXE is delivered through a profile. First click 'Assign to profile' on this package's row (or add it under Profiles), then choose its audience."))
	case errors.Is(err, models.ErrPackageWingetIDRequired):
		return i18n.T(ctx, "packages.err_winget_id_required", i18n.Default("The Winget ID is required for Winget packages"))
	case errors.Is(err, models.ErrPackageWingetIDInvalid):
		return i18n.T(ctx, "packages.err_winget_id_invalid", i18n.Default("The Winget ID is not valid, for example Mozilla.Firefox"))
	case errors.Is(err, models.ErrPackageWingetNoUpload):
		return i18n.T(ctx, "packages.err_winget_source", i18n.Default("Winget packages are installed by ID and cannot be uploaded"))
	case errors.Is(err, models.ErrPackageEXEUploadOnly):
		return i18n.T(ctx, "packages.err_exe_upload_only", i18n.Default("EXE packages must be uploaded"))
	case errors.Is(err, models.ErrPackageHTTPSURLRequired):
		return i18n.T(ctx, "packages.err_https_url", i18n.Default("Enter a valid https:// source URL"))
	case errors.Is(err, models.ErrPackageUploadFileMissing):
		return "Please select a file to upload"
	}
	return err.Error()
}

// SetPackageSelfService changes the portal audience of one package without touching
// the rest of its definition (add, change or remove it from the self-service portal).
func (h *Handler) SetPackageSelfService(c echo.Context) error {
	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}
	packageID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return RenderError(c, partials.ErrorMessage(i18n.T(c.Request().Context(), "packages.invalid_package_id", i18n.Default("Invalid package ID")), false))
	}
	target := fmt.Sprintf("#self-service-error-%s", packageID)
	audience, message := h.packageAudienceFromForm(c)
	if message != "" {
		return h.renderPackageModalError(c, target, message)
	}
	if _, err := h.Model.SetSelfServicePackageAudience(c.Request().Context(), tenantID, packageID, audience); err != nil {
		if ent.IsNotFound(err) {
			return h.renderPackageModalError(c, target, i18n.T(c.Request().Context(), "packages.not_found", i18n.Default("Package not found")))
		}
		if isAudienceError(err) {
			return h.renderPackageCatalogError(c, commonInfo, target, err, false)
		}
		return h.renderPackageModalError(c, target, i18n.T(c.Request().Context(), "packages.self_service_failed", i18n.Default("Could not change the self-service audience")))
	}
	h.notifySelfServiceUpdate("update", packageID.String())
	c.Response().Header().Set("HX-Redirect", partials.GetNavigationUrl(commonInfo, "/software/packages"))
	return c.String(http.StatusOK, "")
}

// renderPackageCatalogError renders a catalog validation error. An existing EXE
// package that still needs a profile also gets a link to the profiles page, so the
// administrator can fix it without searching the menu. While creating there is no
// package row yet, so the message tells to save it with audience "Nobody" first.
func (h *Handler) renderPackageCatalogError(c echo.Context, commonInfo *partials.CommonInfo, target string, err error, creating bool) error {
	ctx := c.Request().Context()
	if errors.Is(err, models.ErrPackageEXENeedsProfile) {
		if creating {
			return h.renderPackageModalError(c, target, i18n.T(ctx, "packages.err_exe_profile_create", i18n.Default("An uploaded EXE is delivered through a profile. Save this package with audience 'Nobody' first, then open Profiles and add it to a profile.")))
		}
		return h.renderPackageModalErrorWithLink(c, target, h.packageErrorMessage(c, err),
			partials.GetNavigationUrl(commonInfo, "/profiles"),
			i18n.T(ctx, "packages.go_to_profiles", i18n.Default("Go to Profiles")))
	}
	return h.renderPackageModalError(c, target, h.packageErrorMessage(c, err))
}

func (h *Handler) renderPackageModalError(c echo.Context, target string, message string) error {
	return h.renderPackageModalErrorWithLink(c, target, message, "", "")
}

func (h *Handler) renderPackageModalErrorWithLink(c echo.Context, target, message, linkURL, linkLabel string) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMETextHTML)
	c.Response().Header().Set(echo.HeaderXContentTypeOptions, "nosniff")
	c.Response().Header().Set(echo.HeaderCacheControl, "no-cache")
	c.Response().Header().Set("HX-Retarget", target)
	c.Response().Header().Set("HX-Reswap", "innerHTML")
	// Mark the response as a validation error so the modal's after-request
	// handler keeps it open (HTMX still treats the 200 response as successful
	// and swaps the alert into the target).
	c.Response().Header().Set("X-Package-Validation", "error")
	return packages_views.PackageModalErrorWithLink(message, linkURL, linkLabel).Render(c.Request().Context(), c.Response().Writer)
}

func (h *Handler) newPackageUploadPath(filename string) (string, error) {
	dir := h.getPackagesDir()
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("package directory is not a real directory")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, fmt.Sprintf("%s_%s", uuid.NewString(), filepath.Base(filename))), nil
}

func (h *Handler) SavePackage(c echo.Context) error {
	errorTarget := "#new-package-error"
	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}

	name := strings.TrimSpace(c.FormValue("name"))
	if name == "" {
		return h.renderPackageModalError(c, errorTarget, "Package name is required")
	}

	description := c.FormValue("description")
	category := strings.TrimSpace(c.FormValue("category"))
	if category == "" {
		category = "General"
	}
	version := strings.TrimSpace(c.FormValue("version"))
	pkgTypeStr := c.FormValue("package_type")
	sourceTypeStr := c.FormValue("source_type")
	sourceURL := strings.TrimSpace(c.FormValue("source_url"))
	checksum := strings.TrimSpace(c.FormValue("checksum"))
	execContextStr := c.FormValue("execution_context")
	silentArgs := c.FormValue("silent_args")
	icon := strings.TrimSpace(c.FormValue("icon"))
	enabled := c.FormValue("enabled") == "on" || c.FormValue("enabled") == "true"

	pkgType := selfservicepackage.PackageType(pkgTypeStr)
	if err := selfservicepackage.PackageTypeValidator(pkgType); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid package type")
	}

	sourceType := selfservicepackage.SourceType(sourceTypeStr)
	if err := selfservicepackage.SourceTypeValidator(sourceType); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid source type")
	}

	execContext := selfservicepackage.ExecutionContext(execContextStr)
	if err := selfservicepackage.ExecutionContextValidator(execContext); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid execution context")
	}

	audience, message := h.packageAudienceFromForm(c)
	if message != "" {
		return h.renderPackageModalError(c, errorTarget, message)
	}
	uploaded, uploadErr := c.FormFile("file")
	if err := models.ValidatePackageSpec(pkgType, sourceType, sourceURL, uploadErr == nil && uploaded != nil); err != nil {
		return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, true)
	}
	if err := h.Model.ValidateAudienceForPackage(c.Request().Context(), tenantID, pkgType, sourceType, uuid.Nil, audience); err != nil {
		return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, true)
	}

	filePath := ""
	uploadCommitted := false
	defer func() {
		if filePath != "" && !uploadCommitted {
			_ = os.Remove(filePath)
		}
	}()
	if sourceType == selfservicepackage.SourceTypeUpload {
		file, err := c.FormFile("file")
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, "Please select a file to upload")
		}

		ext := strings.ToLower(filepath.Ext(file.Filename))
		switch pkgType {
		case selfservicepackage.PackageTypeMsi:
			if ext != ".msi" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .msi for MSI package type")
			}
		case selfservicepackage.PackageTypeExe:
			if ext != ".exe" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .exe for EXE package type")
			}
		case selfservicepackage.PackageTypeZip:
			if ext != ".zip" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .zip for ZIP package type")
			}
		}

		src, err := file.Open()
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not open uploaded file: %v", err))
		}
		defer src.Close()

		destPath, err := h.newPackageUploadPath(file.Filename)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}
		dst, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}

		hasher := sha256.New()
		writer := io.MultiWriter(dst, hasher)
		if _, err := io.Copy(writer, src); err != nil {
			_ = dst.Close()
			os.Remove(destPath)
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not write package file: %v", err))
		}
		if err := dst.Close(); err != nil {
			os.Remove(destPath)
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}

		// Checksum is 100% computed by server after upload
		calcChecksum := hex.EncodeToString(hasher.Sum(nil))
		filePath = destPath
		checksum = calcChecksum
	}

	// Process uploaded custom icon or auto-extract icon
	if iconFile, err := c.FormFile("icon_file"); err == nil && iconFile != nil {
		uploadedIcon, err := icons.ProcessUploadedIcon(iconFile)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Invalid icon file: %v", err))
		}
		if uploadedIcon != "" {
			icon = uploadedIcon
		}
	} else if icon == "" {
		icon = icons.ExtractIcon(name, filePath)
	}

	if resolved := icons.ResolveIconURL(icon, name); resolved != "" {
		icon = resolved
	}

	createdPkg, err := h.Model.CreateSelfServicePackageForTenant(
		c.Request().Context(),
		tenantID,
		name,
		description,
		category,
		version,
		pkgType,
		sourceType,
		sourceURL,
		filePath,
		checksum,
		execContext,
		silentArgs,
		icon,
		enabled,
		audience,
	)
	if err != nil {
		if isAudienceError(err) {
			return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, true)
		}
		return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not create package: %v", err))
	}
	uploadCommitted = true

	h.notifySelfServiceUpdate("create", createdPkg.ID.String())

	redirectURL := "/software/packages"
	redirectURL = partials.GetNavigationUrl(commonInfo, "/software/packages")
	c.Response().Header().Set("HX-Redirect", redirectURL)
	return c.String(http.StatusOK, "")
}

func (h *Handler) UpdatePackage(c echo.Context) error {
	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}
	idStr := c.Param("id")
	if idStr == "" {
		idStr = c.FormValue("id")
	}

	errorTarget := "#edit-package-error"
	if idStr != "" {
		errorTarget = fmt.Sprintf("#edit-package-error-%s, #edit-package-error", idStr)
	}

	pkgID, err := uuid.Parse(idStr)
	if err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid package ID")
	}

	errorTarget = fmt.Sprintf("#edit-package-error-%s, #edit-package-error", pkgID.String())

	existingPkg, err := h.Model.GetSelfServicePackageForTenant(c.Request().Context(), tenantID, pkgID)
	if err != nil {
		return h.renderPackageModalError(c, errorTarget, "Package not found")
	}

	name := strings.TrimSpace(c.FormValue("name"))
	if name == "" {
		return h.renderPackageModalError(c, errorTarget, "Package name is required")
	}

	description := c.FormValue("description")
	category := strings.TrimSpace(c.FormValue("category"))
	if category == "" {
		category = "General"
	}
	version := strings.TrimSpace(c.FormValue("version"))
	pkgTypeStr := c.FormValue("package_type")
	sourceTypeStr := c.FormValue("source_type")
	sourceURL := strings.TrimSpace(c.FormValue("source_url"))
	checksum := strings.TrimSpace(c.FormValue("checksum"))
	execContextStr := c.FormValue("execution_context")
	silentArgs := c.FormValue("silent_args")
	icon := strings.TrimSpace(c.FormValue("icon"))
	enabled := c.FormValue("enabled") == "on" || c.FormValue("enabled") == "true"

	pkgType := selfservicepackage.PackageType(pkgTypeStr)
	if err := selfservicepackage.PackageTypeValidator(pkgType); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid package type")
	}

	sourceType := selfservicepackage.SourceType(sourceTypeStr)
	if err := selfservicepackage.SourceTypeValidator(sourceType); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid source type")
	}

	execContext := selfservicepackage.ExecutionContext(execContextStr)
	if err := selfservicepackage.ExecutionContextValidator(execContext); err != nil {
		return h.renderPackageModalError(c, errorTarget, "Invalid execution context")
	}

	audience, message := h.packageAudienceFromForm(c)
	if message != "" {
		return h.renderPackageModalError(c, errorTarget, message)
	}
	replacement, replacementErr := c.FormFile("file")
	hasFile := (replacementErr == nil && replacement != nil) || existingPkg.FilePath != ""
	if err := models.ValidatePackageSpec(pkgType, sourceType, sourceURL, hasFile); err != nil {
		return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, false)
	}
	if err := h.Model.ValidateAudienceForPackage(c.Request().Context(), tenantID, pkgType, sourceType, pkgID, audience); err != nil {
		return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, false)
	}

	filePath := existingPkg.FilePath
	newFilePath := ""
	updateCommitted := false
	defer func() {
		if newFilePath != "" && !updateCommitted {
			_ = os.Remove(newFilePath)
		}
	}()
	if checksum == "" {
		checksum = existingPkg.ChecksumSha256
	}

	file, fileErr := c.FormFile("file")
	if fileErr == nil && file != nil {
		ext := strings.ToLower(filepath.Ext(file.Filename))
		switch pkgType {
		case selfservicepackage.PackageTypeMsi:
			if ext != ".msi" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .msi for MSI package type")
			}
		case selfservicepackage.PackageTypeExe:
			if ext != ".exe" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .exe for EXE package type")
			}
		case selfservicepackage.PackageTypeZip:
			if ext != ".zip" {
				return h.renderPackageModalError(c, errorTarget, "File extension must be .zip for ZIP package type")
			}
		}

		src, err := file.Open()
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not open uploaded file: %v", err))
		}
		defer src.Close()

		destPath, err := h.newPackageUploadPath(file.Filename)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}
		dst, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}

		hasher := sha256.New()
		writer := io.MultiWriter(dst, hasher)
		if _, err := io.Copy(writer, src); err != nil {
			_ = dst.Close()
			os.Remove(destPath)
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not write package file: %v", err))
		}
		if err := dst.Close(); err != nil {
			os.Remove(destPath)
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not save package file: %v", err))
		}

		// Compute sha256 100% on server
		calcChecksum := hex.EncodeToString(hasher.Sum(nil))
		filePath = destPath
		newFilePath = destPath
		checksum = calcChecksum
	}

	// Process uploaded custom icon or auto-extract
	if iconFile, err := c.FormFile("icon_file"); err == nil && iconFile != nil {
		uploadedIcon, err := icons.ProcessUploadedIcon(iconFile)
		if err != nil {
			return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Invalid icon file: %v", err))
		}
		if uploadedIcon != "" {
			icon = uploadedIcon
		}
	} else if icon == "" {
		if existingPkg.Icon != "" {
			icon = existingPkg.Icon
		} else {
			icon = icons.ExtractIcon(name, filePath)
		}
	}

	if resolved := icons.ResolveIconURL(icon, name); resolved != "" {
		icon = resolved
	}

	_, err = h.Model.UpdateSelfServicePackageForTenant(
		c.Request().Context(),
		tenantID,
		pkgID,
		name,
		description,
		category,
		version,
		pkgType,
		sourceType,
		sourceURL,
		filePath,
		checksum,
		execContext,
		silentArgs,
		icon,
		enabled,
		audience,
	)
	if err != nil {
		if isAudienceError(err) {
			return h.renderPackageCatalogError(c, commonInfo, errorTarget, err, false)
		}
		return h.renderPackageModalError(c, errorTarget, fmt.Sprintf("Could not update package: %v", err))
	}
	h.notifySelfServiceUpdate("update", pkgID.String())
	updateCommitted = true
	if newFilePath != "" && existingPkg.FilePath != "" && existingPkg.FilePath != newFilePath {
		if oldPath, err := models.CanonicalManagedPackageFile(h.getPackagesDir(), existingPkg.FilePath); err == nil {
			_ = os.Remove(oldPath)
		}
	}

	redirectURL := "/software/packages"
	redirectURL = partials.GetNavigationUrl(commonInfo, "/software/packages")
	c.Response().Header().Set("HX-Redirect", redirectURL)
	return c.String(http.StatusOK, "")
}

func (h *Handler) DeletePackage(c echo.Context) error {
	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}
	idStr := c.Param("id")
	if idStr == "" {
		idStr = c.FormValue("id")
	}

	pkgID, err := uuid.Parse(idStr)
	if err != nil {
		return RenderError(c, partials.ErrorMessage(i18n.T(c.Request().Context(), "packages.invalid_package_id", i18n.Default("Invalid package ID")), false))
	}

	errorTarget := fmt.Sprintf("#delete-package-error-%s", pkgID)
	ctx := c.Request().Context()
	linked, err := h.Model.DeleteSelfServicePackageForTenant(ctx, tenantID, pkgID, h.getPackagesDir())
	if err != nil {
		log.Printf("[ERROR]: could not delete package %s: %v", pkgID, err)
		switch {
		case errors.Is(err, models.ErrPackageInUse):
			message := i18n.T(ctx, "packages.delete_in_use", i18n.Default("This package is assigned to one or more profiles"))
			if len(linked) > 0 {
				names := make([]string, 0, len(linked))
				for _, profile := range linked {
					names = append(names, profile.Name)
				}
				message = fmt.Sprintf("%s: %s", message, strings.Join(names, ", "))
			}
			return h.renderPackageModalError(c, errorTarget, message)
		case ent.IsNotFound(err):
			return h.renderPackageModalError(c, errorTarget, i18n.T(ctx, "packages.not_found", i18n.Default("Package not found")))
		}
		// The cause (paths, drivers) stays in the server log above; the user only gets the category.
		return h.renderPackageModalError(c, errorTarget, i18n.T(ctx, "packages.delete_failed", i18n.Default("Could not delete package")))
	}
	h.notifySelfServiceUpdate("delete", pkgID.String())

	redirectURL := "/software/packages"
	redirectURL = partials.GetNavigationUrl(commonInfo, "/software/packages")
	c.Response().Header().Set("HX-Redirect", redirectURL)
	return c.String(http.StatusOK, "")
}

func (h *Handler) AssignPackage(c echo.Context) error {
	commonInfo, err := h.GetCommonInfo(c)
	if err != nil {
		return err
	}
	tenantID, err := packageTenantID(commonInfo)
	if err != nil {
		return err
	}
	packageID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return RenderError(c, partials.ErrorMessage(i18n.T(c.Request().Context(), "packages.invalid_package_id", i18n.Default("Invalid package ID")), false))
	}
	profileID, err := strconv.Atoi(c.FormValue("profile_id"))
	if err != nil {
		return RenderError(c, partials.ErrorMessage(i18n.T(c.Request().Context(), "packages.invalid_profile_id", i18n.Default("Invalid profile ID")), false))
	}
	var detection []models.EXEProfileDetection
	if c.FormValue("exe-detection-name") != "" || c.FormValue("exe-detection-version") != "" {
		fields, err := exeProfileDetection(c)
		if err != nil {
			return h.renderPackageModalError(c, fmt.Sprintf("#assign-package-error-%s", packageID), err.Error())
		}
		detection = append(detection, fields.WithSite(exeProfileSite(c)))
	}
	if err := h.Model.AssignSelfServicePackageToProfile(c.Request().Context(), tenantID, profileID, packageID, detection...); err != nil {
		message := i18n.T(c.Request().Context(), "packages.assign_failed", i18n.Default("Could not assign package to profile"))
		if errors.Is(err, models.ErrPackageAssignmentUnsupported) {
			message = i18n.T(c.Request().Context(), "packages.assign_unsupported", i18n.Default("This package type cannot be assigned to a profile"))
		} else if errors.Is(err, models.ErrEXEProfileDetection) {
			message = i18n.T(c.Request().Context(), "packages.exe_detection_required", i18n.Default("Enter the exact uninstall registry display name and version and a valid timeout"))
		} else if errors.Is(err, models.ErrPackageAlreadyAssigned) {
			message = i18n.T(c.Request().Context(), "packages.already_assigned", i18n.Default("This package is already assigned to the selected profile"))
		} else if errors.Is(err, models.ErrPackageSourceMissing) {
			message = i18n.T(c.Request().Context(), "packages.source_missing", i18n.Default("The package source is required before assignment"))
		} else if errors.Is(err, models.ErrPackageSourceInvalid) {
			message = i18n.T(c.Request().Context(), "packages.source_invalid", i18n.Default("The package source URL is invalid"))
		}
		return h.renderPackageModalError(c, fmt.Sprintf("#assign-package-error-%s", packageID), message)
	}
	h.notifySelfServiceUpdate("update", packageID.String())
	c.Response().Header().Set("HX-Redirect", partials.GetNavigationUrl(commonInfo, "/software/packages"))
	return c.String(http.StatusOK, "")
}

func (h *Handler) DownloadPackage(c echo.Context) error {
	identity, authorized := h.authenticatePackageRequest(c)
	if !authorized {
		return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized: valid console session or agent mTLS certificate required")
	}

	idStr := c.Param("id")
	pkgID, err := uuid.Parse(idStr)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid package ID")
	}

	ctx := c.Request().Context()

	// 1. Tenant-scoped lookup: a missing or foreign-tenant package is a 404.
	pkg, err := h.Model.GetSelfServicePackageForTenant(ctx, identity.TenantID, pkgID)
	global := false
	if ent.IsNotFound(err) && !identity.Session {
		// Agents may also fetch global (tenant-less) uploaded EXE installers.
		candidate, globalErr := h.Model.GetSelfServicePackageForTenant(ctx, -1, pkgID)
		if globalErr == nil && candidate.PackageType == selfservicepackage.PackageTypeExe && candidate.SourceType == selfservicepackage.SourceTypeUpload {
			pkg, err, global = candidate, nil, true
		}
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, "Package not found")
	}

	// 2. Fail-closed: disabled packages are not downloadable for any package
	// type, and are reported exactly like a missing package.
	if !pkg.Enabled {
		return echo.NewHTTPError(http.StatusNotFound, "Package not found")
	}

	// 3. Agents must be allowed to download the package: either the portal channel
	// (the package is offered to this agent) or the profile channel. They are independent.
	isUploadedEXE := pkg.PackageType == selfservicepackage.PackageTypeExe && pkg.SourceType == selfservicepackage.SourceTypeUpload
	if !identity.Session && !global && h.Model.AgentCanAccessPortalPackage(ctx, identity.TenantID, identity.AgentID, pkgID) {
		// Portal audience grants the download. An uploaded EXE additionally needs a profile
		// exe_install assignment: SetSelfServicePackageAudience/ValidateAudienceForPackage already
		// refuse to offer such an EXE, so this read-side check is defense in depth for legacy or
		// hand-edited rows. The agent executor can install an exe directly, so this is a
		// console policy (an EXE is offered only with detection metadata), not an agent limit.
		if isUploadedEXE && !h.Model.UploadedEXEHasProfileAssignment(ctx, identity.TenantID, pkgID) {
			return echo.NewHTTPError(http.StatusNotFound, "Package not found")
		}
	} else if !identity.Session {
		if pkg.PackageType == selfservicepackage.PackageTypeExe && pkg.SourceType == selfservicepackage.SourceTypeUpload {
			scopeTenantID := identity.TenantID
			if global {
				scopeTenantID = -1
			}
			if !h.Model.UploadedEXEHasProfileAssignment(ctx, scopeTenantID, pkgID) {
				return echo.NewHTTPError(http.StatusNotFound, "Package not found")
			}
			if !h.Model.AgentCanDownloadUploadedEXE(ctx, identity.AgentID, identity.TenantID, pkgID, global) {
				return echo.NewHTTPError(http.StatusForbidden, "Package is not assigned to this agent")
			}
		} else if !h.Model.AgentCanDownloadSelfServicePackage(ctx, identity.AgentID, identity.TenantID, pkgID) {
			return echo.NewHTTPError(http.StatusForbidden, "Package is not assigned to this agent")
		}
	}

	if pkg.SourceType == selfservicepackage.SourceTypeHTTPS && pkg.SourceURL != "" {
		return c.Redirect(http.StatusFound, pkg.SourceURL)
	}

	if pkg.FilePath == "" {
		return echo.NewHTTPError(http.StatusNotFound, "Package file not specified")
	}

	if _, err := os.Stat(pkg.FilePath); os.IsNotExist(err) {
		return echo.NewHTTPError(http.StatusNotFound, "Package file not found on disk")
	}

	if pkg.ChecksumSha256 != "" {
		c.Response().Header().Set("X-Checksum-SHA256", pkg.ChecksumSha256)
	}

	filename := filepath.Base(pkg.FilePath)
	if idx := strings.Index(filename, "_"); idx != -1 {
		filename = filename[idx+1:]
	}

	return c.Attachment(pkg.FilePath, filename)
}

func (h *Handler) APIGetPackages(c echo.Context) error {
	identity, authorized := h.authenticatePackageRequest(c)
	if !authorized {
		return echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized")
	}

	// All paths use tenant-scoped queries to prevent cross-tenant access. An agent only
	// receives the packages the portal offers to it; a console session lists the whole
	// catalog of its tenant.
	var pkgs []*ent.SelfServicePackage
	var err error
	if identity.Session {
		pkgs, err = h.Model.GetSelfServicePackagesForTenant(c.Request().Context(), identity.TenantID)
	} else {
		pkgs, err = h.Model.PortalPackagesForAgent(c.Request().Context(), identity.TenantID, identity.AgentID)
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Could not retrieve packages: %v", err))
	}

	type PackageResponse struct {
		ID               string    `json:"id"`
		Name             string    `json:"name"`
		Description      string    `json:"description,omitempty"`
		Category         string    `json:"category"`
		Version          string    `json:"version,omitempty"`
		PackageType      string    `json:"package_type"`
		SourceType       string    `json:"source_type"`
		SourceURL        string    `json:"source_url,omitempty"`
		ChecksumSha256   string    `json:"checksum_sha256,omitempty"`
		ExecutionContext string    `json:"execution_context"`
		SilentArgs       string    `json:"silent_args,omitempty"`
		Icon             string    `json:"icon,omitempty"`
		IconURL          string    `json:"icon_url,omitempty"`
		Enabled          bool      `json:"enabled"`
		DownloadURL      string    `json:"download_url"`
		UpdatedAt        time.Time `json:"updated_at"`
	}

	response := make([]PackageResponse, 0, len(pkgs))
	for _, p := range pkgs {
		if !p.Enabled {
			continue
		}
		// An uploaded EXE can only be installed through a profile exe_install task, so the
		// portal does not offer one that no profile carries.
		if !identity.Session && p.PackageType == selfservicepackage.PackageTypeExe && p.SourceType == selfservicepackage.SourceTypeUpload &&
			!h.Model.UploadedEXEHasProfileAssignment(c.Request().Context(), identity.TenantID, p.ID) {
			continue
		}
		resolvedIcon := icons.ResolveIconURL(p.Icon, p.Name)
		downloadURL := ""
		if p.PackageType != selfservicepackage.PackageTypeWinget {
			downloadURL = fmt.Sprintf("/api/v1/packages/download/%s", p.ID.String())
		}
		response = append(response, PackageResponse{
			ID:               p.ID.String(),
			Name:             p.Name,
			Description:      p.Description,
			Category:         p.Category,
			Version:          p.Version,
			PackageType:      p.PackageType.String(),
			SourceType:       p.SourceType.String(),
			SourceURL:        p.SourceURL,
			ChecksumSha256:   p.ChecksumSha256,
			ExecutionContext: p.ExecutionContext.String(),
			SilentArgs:       p.SilentArgs,
			Icon:             resolvedIcon,
			IconURL:          resolvedIcon,
			Enabled:          p.Enabled,
			DownloadURL:      downloadURL,
			UpdatedAt:        p.UpdatedAt,
		})
	}

	return c.JSON(http.StatusOK, response)
}
