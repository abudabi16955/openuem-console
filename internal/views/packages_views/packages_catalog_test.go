package packages_views

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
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

func renderCatalog(t *testing.T, pkgs []*ent.SelfServicePackage, linked map[uuid.UUID][]*ent.Profile, catalog CatalogData) string {
	t.Helper()
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	request := httptest.NewRequest(http.MethodGet, "/software/packages", nil)
	ctx, err := ctxi18n.WithLocale(request.Context(), "en")
	require.NoError(t, err)
	e := echo.New()
	echoContext := e.NewContext(request.WithContext(ctx), httptest.NewRecorder())
	var rendered bytes.Buffer
	require.NoError(t, Packages(echoContext, partials.NewPaginationAndSort(10), filters.SelfServicePackageFilter{}, pkgs, nil, linked, catalog, 10, &partials.CommonInfo{}).Render(ctx, &rendered))
	return rendered.String()
}

func rowFor(t *testing.T, html, name string) string {
	t.Helper()
	for _, seg := range strings.Split(html, "<tr") {
		if strings.Contains(seg, ">"+name+"<") {
			return seg
		}
	}
	t.Fatalf("row %q not found", name)
	return ""
}

func TestSoftwareCatalogColumnsAndRowActions(t *testing.T) {
	agentA := &ent.Agent{ID: "agent-a", Hostname: "pc-a", Nickname: "Reception"}
	agentB := &ent.Agent{ID: "agent-b", Hostname: "pc-b"}
	base := func(name string, pt selfservicepackage.PackageType, st selfservicepackage.SourceType) *ent.SelfServicePackage {
		return &ent.SelfServicePackage{ID: uuid.New(), Name: name, Category: "General", Enabled: true, PackageType: pt, SourceType: st, ExecutionContext: selfservicepackage.ExecutionContextSystem}
	}
	all := base("All package", selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeUpload)
	all.SelfServiceAll = true
	all.FilePath = "all.msi"
	selected := base("Selected package", selfservicepackage.PackageTypeMsi, selfservicepackage.SourceTypeUpload)
	selected.FilePath = "selected.msi"
	selected.Edges.Recipients = []*ent.Agent{agentA, agentB}
	none := base("None package", selfservicepackage.PackageTypeWinget, selfservicepackage.SourceTypeHTTPS)
	zip := base("Zip package", selfservicepackage.PackageTypeZip, selfservicepackage.SourceTypeUpload)
	zip.FilePath = "zip.zip"
	pkgs := []*ent.SelfServicePackage{all, selected, none, zip}
	linked := map[uuid.UUID][]*ent.Profile{
		all.ID: {{ID: 1, Name: "Workstations"}, {ID: 2, Name: "Servers"}},
	}
	html := renderCatalog(t, pkgs, linked, CatalogData{
		Agents:        []*ent.Agent{agentA, agentB},
		FileAvailable: map[uuid.UUID]bool{all.ID: true, zip.ID: true}, // selected.msi is missing on disk
	})

	require.Contains(t, html, "Software Catalog")
	require.Contains(t, html, ">Self-service</th>")
	require.Contains(t, html, ">Profile</th>")

	allRow := rowFor(t, html, "All package")
	require.Contains(t, allRow, ">All</span>")
	require.Contains(t, allRow, `title="Workstations, Servers"`)
	require.Contains(t, allRow, ">Workstations</a>")
	require.Contains(t, allRow, ">Servers</a>")
	require.Contains(t, allRow, "/api/v1/packages/download/"+all.ID.String())
	require.Contains(t, allRow, "Remove from self-service")

	selectedRow := rowFor(t, html, "Selected package")
	require.Contains(t, selectedRow, "2 agents")
	require.Contains(t, selectedRow, "Reception (pc-a), pc-b")
	require.Contains(t, selectedRow, "Not assigned")
	require.NotContains(t, selectedRow, "/api/v1/packages/download/", "download must be hidden when the file is missing")

	noneRow := rowFor(t, html, "None package")
	require.Contains(t, noneRow, ">No</span>")
	require.Contains(t, noneRow, "Add to self-service")
	require.NotContains(t, noneRow, "Remove from self-service")
	require.Contains(t, noneRow, "Assign to profile")
	require.NotContains(t, noneRow, "/api/v1/packages/download/", "winget has no file to download")

	zipRow := rowFor(t, html, "Zip package")
	require.Contains(t, zipRow, "ZIP/script packages cannot be assigned to a profile")
	require.NotContains(t, zipRow, `uk-toggle="target: #assign-package-modal-`+zip.ID.String()+`"`)
	require.NotContains(t, html, `id="assign-package-modal-`+zip.ID.String()+`"`)
	require.Contains(t, html, `id="assign-package-modal-`+none.ID.String()+`"`)

	tableEnd := strings.LastIndex(html, "</table>")
	for _, pkg := range pkgs {
		for _, prefix := range []string{"audience-modal-", "audience-remove-modal-"} {
			idx := strings.Index(html, `id="`+prefix+pkg.ID.String()+`"`)
			require.Greater(t, idx, tableEnd, "%s%s must be rendered after the table", prefix, pkg.ID)
		}
	}
}

func TestSoftwareCatalogFormsAreTypeDependentAndNeedExplicitAudience(t *testing.T) {
	agent := &ent.Agent{ID: "agent-a", Hostname: "pc-a"}
	pkg := &ent.SelfServicePackage{ID: uuid.New(), Name: "Edge", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeWinget, SourceType: selfservicepackage.SourceTypeHTTPS, SourceURL: "Microsoft.Edge", ExecutionContext: selfservicepackage.ExecutionContextSystem}
	html := renderCatalog(t, []*ent.SelfServicePackage{pkg}, nil, CatalogData{Agents: []*ent.Agent{agent}})

	newIdx := strings.Index(html, `id="new-package-modal"`)
	require.Greater(t, newIdx, 0)
	newModal := html[newIdx:]
	newModal = newModal[:strings.Index(newModal, "<script>")]
	// New package: no portal choice is preselected.
	require.NotRegexp(t, regexp.MustCompile(`name="self_service_scope"[^>]*checked`), newModal)
	require.Contains(t, newModal, `data-package-form`)
	require.Contains(t, newModal, `data-role="winget-section"`)
	require.Contains(t, newModal, `value="agent-a"`)

	editIdx := strings.Index(html, `id="edit-package-modal-`+pkg.ID.String()+`"`)
	require.Greater(t, editIdx, 0)
	editModal := html[editIdx:]
	editModal = editModal[:strings.Index(editModal, `id="audience-modal-`)]
	// Winget edit: the Winget ID input carries the stored ID and the https URL input is disabled.
	require.Regexp(t, regexp.MustCompile(`name="source_url"[^>]*value="Microsoft.Edge"`), editModal)
	require.Regexp(t, regexp.MustCompile(`placeholder="https://example.com/installer.msi"[^>]*disabled`), editModal)
	// "none" is shown as the current explicit decision when editing.
	require.Regexp(t, regexp.MustCompile(`value="none"[^>]*checked`), editModal)
}

func TestSoftwareCatalogEditPreselectsCurrentAudience(t *testing.T) {
	agentA := &ent.Agent{ID: "agent-a", Hostname: "pc-a"}
	agentB := &ent.Agent{ID: "agent-b", Hostname: "pc-b"}
	pkg := &ent.SelfServicePackage{ID: uuid.New(), Name: "Picked", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeHTTPS, SourceURL: "https://example.com/a.msi", ExecutionContext: selfservicepackage.ExecutionContextSystem}
	pkg.Edges.Recipients = []*ent.Agent{agentB}
	html := renderCatalog(t, []*ent.SelfServicePackage{pkg}, nil, CatalogData{Agents: []*ent.Agent{agentA, agentB}})

	idx := strings.Index(html, `id="audience-modal-`+pkg.ID.String()+`"`)
	require.Greater(t, idx, 0)
	modal := html[idx:]
	modal = modal[:strings.Index(modal, `id="audience-remove-modal-`)]
	require.Regexp(t, regexp.MustCompile(`value="selected"[^>]*checked`), modal)
	require.Regexp(t, regexp.MustCompile(`value="agent-b"[^>]*checked`), modal)
	require.NotRegexp(t, regexp.MustCompile(`value="agent-a"[^>]*checked`), modal)
}

// Light and dark readability (docs/TESTING.md section 6): every form label of the
// catalog must switch to white text on the dark modal background.
func TestSoftwareCatalogLabelsReadableInDarkMode(t *testing.T) {
	pkg := &ent.SelfServicePackage{ID: uuid.New(), Name: "Picked", Category: "General", Enabled: true, PackageType: selfservicepackage.PackageTypeExe, SourceType: selfservicepackage.SourceTypeUpload, FilePath: "a.exe", ExecutionContext: selfservicepackage.ExecutionContextSystem}
	html := renderCatalog(t, []*ent.SelfServicePackage{pkg}, nil, CatalogData{Agents: []*ent.Agent{{ID: "a", Hostname: "pc"}}, FileAvailable: map[uuid.UUID]bool{pkg.ID: true}})

	labels := regexp.MustCompile(`(?s)<(?:label|span) class="([^"]*uk-form-label[^"]*)"`).FindAllStringSubmatch(html, -1)
	require.NotEmpty(t, labels)
	for _, label := range labels {
		require.Contains(t, label[1], "dark:text-white", "label %q is unreadable in dark mode", label[1])
	}
}
