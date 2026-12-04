package packages_views

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/invopop/ctxi18n"
	"github.com/labstack/echo/v4"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/views/filters"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/open-uem/openuem-console/internal/views/partials"
	"github.com/stretchr/testify/require"
)

func TestAssignPackageModalEmptyAndActiveProfiles(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	ctx, err := ctxi18n.WithLocale(context.Background(), "en")
	require.NoError(t, err)
	pkg := &ent.SelfServicePackage{ID: uuid.New()}
	common := &partials.CommonInfo{}

	var empty bytes.Buffer
	require.NoError(t, AssignPackageModal(pkg, nil, common).Render(ctx, &empty))
	require.Contains(t, empty.String(), "No active profiles are available")
	require.Contains(t, empty.String(), "disabled")
	require.Contains(t, empty.String(), "assign-package-error-"+pkg.ID.String())

	var active bytes.Buffer
	require.NoError(t, AssignPackageModal(pkg, []*ent.Profile{{ID: 7, Name: "Workstations"}}, common).Render(ctx, &active))
	require.Contains(t, active.String(), "Workstations")
	require.Contains(t, active.String(), `for="assign-profile-`+pkg.ID.String()+`"`)
}

func TestDeletePackageModalShowsLinkedProfilesAndDisablesDelete(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	ctx, err := ctxi18n.WithLocale(context.Background(), "en")
	require.NoError(t, err)
	pkg := &ent.SelfServicePackage{ID: uuid.New(), Name: "Managed package"}
	var rendered bytes.Buffer
	require.NoError(t, DeletePackageModal(pkg, []*ent.Profile{{ID: 9, Name: "Locked profile"}}, &partials.CommonInfo{}).Render(ctx, &rendered))
	require.Contains(t, rendered.String(), "Locked profile")
	require.Contains(t, rendered.String(), "delete-package-error-"+pkg.ID.String())
	require.NotContains(t, rendered.String(), `type="submit"`)
}

func TestPackagesTableUsesStableColumnsAndThemeBadge(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	request := httptest.NewRequest(http.MethodGet, "/software/packages?type=exe", nil)
	ctx, err := ctxi18n.WithLocale(request.Context(), "en")
	require.NoError(t, err)
	request = request.WithContext(ctx)
	e := echo.New()
	echoContext := e.NewContext(request, httptest.NewRecorder())
	pkg := &ent.SelfServicePackage{
		ID: uuid.New(), Name: "Windows package", Category: "General", Enabled: true,
		PackageType: selfservicepackage.PackageTypeExe, SourceType: selfservicepackage.SourceTypeHTTPS,
		ExecutionContext: selfservicepackage.ExecutionContextSystem,
	}
	msi := &ent.SelfServicePackage{ID: uuid.New(), Name: "MSI utility", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeHTTPS, ExecutionContext: selfservicepackage.ExecutionContextUser}
	winget := &ent.SelfServicePackage{ID: uuid.New(), Name: "Winget helper", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeWinget, SourceType: selfservicepackage.SourceTypeHTTPS, ExecutionContext: selfservicepackage.ExecutionContextSystem}
	zipPackage := &ent.SelfServicePackage{ID: uuid.New(), Name: "macOS archive", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeZip, SourceType: selfservicepackage.SourceTypeHTTPS, ExecutionContext: selfservicepackage.ExecutionContextUser}
	linuxPackage := &ent.SelfServicePackage{ID: uuid.New(), Name: "Linux archive", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeZip, SourceType: selfservicepackage.SourceTypeHTTPS, ExecutionContext: selfservicepackage.ExecutionContextSystem}
	pagination := partials.NewPaginationAndSort(10)
	var rendered bytes.Buffer
	require.NoError(t, Packages(echoContext, pagination, filters.SelfServicePackageFilter{Type: "exe"}, []*ent.SelfServicePackage{pkg, msi, winget, zipPackage, linuxPackage}, nil, map[uuid.UUID][]*ent.Profile{}, CatalogData{}, 10, &partials.CommonInfo{}).Render(ctx, &rendered))
	html := rendered.String()
	require.Contains(t, html, "uk-table-responsive w-full")
	require.Contains(t, html, `class="w-48"`)
	require.Contains(t, html, `class="w-36"`)
	require.Contains(t, html, `class="w-28"`)
	require.Contains(t, html, `class="w-40 text-right"`)
	require.Contains(t, html, "uk-badge uk-badge-primary text-xs font-mono\">Windows")
	require.Contains(t, html, "uk-badge uk-badge-secondary text-xs font-mono\">macOS")
	require.Contains(t, html, "uk-badge uk-badge-secondary text-xs font-mono\">Linux")
	require.NotContains(t, html, "class=\"uk-badge bg-")
	require.NotRegexp(t, regexp.MustCompile(`class="[^"]*uk-badge[^"]*bg-[^"]*"`), html)
	require.NotContains(t, html, "uk-badge-default")
}
