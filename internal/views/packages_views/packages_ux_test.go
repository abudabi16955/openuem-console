package packages_views

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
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

func renderCatalogFor(t *testing.T, commonInfo *partials.CommonInfo, pkgs []*ent.SelfServicePackage, linked map[uuid.UUID][]*ent.Profile) string {
	t.Helper()
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	request := httptest.NewRequest(http.MethodGet, "/software/packages", nil)
	ctx, err := ctxi18n.WithLocale(request.Context(), "en")
	require.NoError(t, err)
	echoContext := echo.New().NewContext(request.WithContext(ctx), httptest.NewRecorder())
	var rendered bytes.Buffer
	require.NoError(t, Packages(echoContext, partials.NewPaginationAndSort(10), filters.SelfServicePackageFilter{}, pkgs, nil, linked, CatalogData{}, 10, commonInfo).Render(ctx, &rendered))
	return rendered.String()
}

func uxPackage(name string, pt selfservicepackage.PackageType) *ent.SelfServicePackage {
	st := selfservicepackage.SourceTypeUpload
	if pt == selfservicepackage.PackageTypeWinget {
		st = selfservicepackage.SourceTypeHTTPS
	}
	return &ent.SelfServicePackage{ID: uuid.New(), Name: name, Category: "General", Enabled: true, PackageType: pt, SourceType: st, ExecutionContext: selfservicepackage.ExecutionContextSystem}
}

func profilesNamed(names ...string) []*ent.Profile {
	profiles := make([]*ent.Profile, 0, len(names))
	for i, name := range names {
		profiles = append(profiles, &ent.Profile{ID: i + 1, Name: name})
	}
	return profiles
}

func TestPackagesProfileColumnListsNamesAsLinks(t *testing.T) {
	none := uxPackage("NoneMsi", selfservicepackage.PackageTypeMsi)
	one := uxPackage("OneMsi", selfservicepackage.PackageTypeMsi)
	three := uxPackage("ThreeMsi", selfservicepackage.PackageTypeMsi)
	five := uxPackage("FiveMsi", selfservicepackage.PackageTypeMsi)
	linked := map[uuid.UUID][]*ent.Profile{
		one.ID:   profilesNamed("Alpha"),
		three.ID: profilesNamed("Alpha", "Bravo", "Charlie"),
		five.ID:  profilesNamed("Alpha", "Bravo", "Charlie", "Delta", "Echo"),
	}
	html := renderCatalogFor(t, &partials.CommonInfo{TenantID: "-1", SiteID: "-1"}, []*ent.SelfServicePackage{none, one, three, five}, linked)

	row := rowFor(t, html, "NoneMsi")
	require.Contains(t, row, "Not assigned")
	require.NotContains(t, row, "Requires a profile", "only EXE needs a profile")

	row = rowFor(t, html, "OneMsi")
	require.Contains(t, row, `href="/profiles/1"`)
	require.Contains(t, row, ">Alpha</a>")
	require.NotContains(t, row, "Not assigned")

	row = rowFor(t, html, "ThreeMsi")
	for _, name := range []string{"Alpha", "Bravo", "Charlie"} {
		require.Contains(t, row, ">"+name+"</a>")
	}
	require.NotContains(t, row, "+")

	row = rowFor(t, html, "FiveMsi")
	require.Contains(t, row, ">Alpha</a>")
	require.Contains(t, row, ">Bravo</a>")
	require.NotContains(t, row, ">Charlie</a>")
	require.Contains(t, row, "+3")
	require.Contains(t, row, `title="Alpha, Bravo, Charlie, Delta, Echo"`, "the full list is the tooltip")
}

func TestPackagesProfileLinksKeepTenantScope(t *testing.T) {
	pkg := uxPackage("TenantMsi", selfservicepackage.PackageTypeMsi)
	html := renderCatalogFor(t, &partials.CommonInfo{TenantID: "7", SiteID: "-1"}, []*ent.SelfServicePackage{pkg}, map[uuid.UUID][]*ent.Profile{pkg.ID: profilesNamed("Alpha")})
	require.Contains(t, rowFor(t, html, "TenantMsi"), `href="/tenant/7/profiles/1"`)
}

func TestPackagesExeWithoutProfileShowsRequiresProfileBadge(t *testing.T) {
	bare := uxPackage("BareExe", selfservicepackage.PackageTypeExe)
	assigned := uxPackage("AssignedExe", selfservicepackage.PackageTypeExe)
	html := renderCatalogFor(t, &partials.CommonInfo{TenantID: "-1", SiteID: "-1"}, []*ent.SelfServicePackage{bare, assigned}, map[uuid.UUID][]*ent.Profile{assigned.ID: profilesNamed("Alpha")})

	row := rowFor(t, html, "BareExe")
	require.Contains(t, row, "Requires a profile")
	require.Contains(t, row, `href="/profiles"`)
	require.NotContains(t, rowFor(t, html, "AssignedExe"), "Requires a profile")
}

func TestPackageFormsKeepAdvancedArgumentsVisibleForWinget(t *testing.T) {
	winget := uxPackage("WingetPkg", selfservicepackage.PackageTypeWinget)
	winget.SourceURL = "Mozilla.Firefox"
	winget.SilentArgs = "--source msstore"
	msi := uxPackage("MsiPkg", selfservicepackage.PackageTypeMsi)
	msi.SilentArgs = "/quiet"
	html := renderCatalogFor(t, &partials.CommonInfo{TenantID: "-1", SiteID: "-1"}, []*ent.SelfServicePackage{winget, msi}, nil)

	section := func(from string) string {
		idx := strings.Index(html, from)
		require.Greater(t, idx, 0, from)
		rest := html[idx:]
		start := strings.Index(rest, `data-role="silent-section"`)
		require.Greater(t, start, 0)
		end := strings.Index(rest[start:], `</div>`)
		return rest[start : start+end]
	}
	editWinget := section(`id="edit-package-modal-` + winget.ID.String() + `"`)
	require.NotContains(t, editWinget, `data-role="silent-section" class=`, "the field itself is never hidden")
	require.Contains(t, editWinget, `name="silent_args"`)
	require.Contains(t, editWinget, `value="--source msstore"`, "the stored arguments are kept and editable")
	require.Contains(t, editWinget, `placeholder="--source msstore"`)
	require.Regexp(t, `data-role="advanced-label" class="[^"]*"`, editWinget)
	require.NotRegexp(t, `data-role="advanced-label" class="[^"]*hidden`, editWinget, "advanced label visible for Winget")
	require.Regexp(t, `data-role="silent-label" class="[^"]*hidden`, editWinget)
	require.Contains(t, editWinget, "Advanced Arguments (optional)")
	require.Contains(t, editWinget, "--silent --accept-source-agreements --accept-package-agreements --source winget")
	noteText := editWinget[strings.Index(editWinget, `data-role="silent-winget-note"`):]
	require.Contains(t, noteText, "apply only to the self-service portal", "the note states the portal-only scope")
	require.Contains(t, noteText, "a Winget task in a profile does not use them yet", "the note does not promise profile support")
	require.NotContains(t, strings.ToLower(noteText), "also applies to profile")
	require.Contains(t, noteText, "--source msstore", "msstore is still documented for the portal")
	require.NotRegexp(t, `data-role="silent-winget-note" class="[^"]*hidden`, editWinget, "the note is visible for Winget")

	editMsi := section(`id="edit-package-modal-` + msi.ID.String() + `"`)
	require.Contains(t, editMsi, `name="silent_args"`)
	require.Contains(t, editMsi, `placeholder="/quiet /norestart"`)
	require.Regexp(t, `data-role="advanced-label" class="[^"]*hidden`, editMsi)
	require.NotRegexp(t, `data-role="silent-label" class="[^"]*hidden`, editMsi)
	require.Regexp(t, `data-role="silent-winget-note" class="[^"]*hidden`, editMsi)

	// The type switch relabels the shared field for the add and edit forms alike.
	require.Contains(t, html, "[data-role=advanced-label]")
	require.NotContains(t, html, "silent.classList.toggle('hidden', isWinget)")
}

func TestPackageCreateFormExplainsEXEAudience(t *testing.T) {
	html := renderCatalogFor(t, &partials.CommonInfo{TenantID: "-1", SiteID: "-1"}, []*ent.SelfServicePackage{uxPackage("AnyExe", selfservicepackage.PackageTypeExe)}, nil)
	require.Equal(t, 1, strings.Count(html, `data-role="exe-create-note"`), "only the add form has the note: edit forms have a row")
	require.Contains(t, html, "Save this package with audience &#39;Nobody&#39; first")
	require.Contains(t, html, "[data-role=exe-create-note]", "the type switch shows it for EXE")
}

func TestPackageModalErrorWithLink(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	var plain, linked bytes.Buffer
	require.NoError(t, PackageModalError("Plain <b>text</b>").Render(t.Context(), &plain))
	require.Contains(t, plain.String(), "Plain &lt;b&gt;text&lt;/b&gt;")
	require.NotContains(t, plain.String(), "<a href")

	require.NoError(t, PackageModalErrorWithLink("Do it first", "/tenant/1/profiles", "Go to Profiles").Render(t.Context(), &linked))
	require.Contains(t, linked.String(), `<a href="/tenant/1/profiles"`)
	require.Contains(t, linked.String(), ">Go to Profiles</a>")
}
