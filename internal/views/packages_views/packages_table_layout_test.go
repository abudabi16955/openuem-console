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

// TestPackagesTableModalsOutsideTableAfterFilter guards the HTMX filter regression:
// after a filter request the table is swapped with outerHTML and UIkit does not
// re-initialize the new DOM, so modals rendered inside a row cell were pushed
// into the normal flow and broke the row layout.
func TestPackagesTableModalsOutsideTableAfterFilter(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	request := httptest.NewRequest(http.MethodGet, "/software/packages?type=msi", nil)
	ctx, err := ctxi18n.WithLocale(request.Context(), "en")
	require.NoError(t, err)
	request = request.WithContext(ctx)
	e := echo.New()
	echoContext := e.NewContext(request, httptest.NewRecorder())

	pkg := &ent.SelfServicePackage{
		ID:               uuid.New(),
		Name:             "MSI utility",
		Category:         "General",
		Enabled:          true,
		PackageType:      selfservicepackage.PackageTypeMsi,
		SourceType:       selfservicepackage.SourceTypeHTTPS,
		ExecutionContext: selfservicepackage.ExecutionContextUser,
	}

	pagination := partials.NewPaginationAndSort(10)
	var rendered bytes.Buffer
	require.NoError(t, Packages(echoContext, pagination, filters.SelfServicePackageFilter{Type: "msi"}, []*ent.SelfServicePackage{pkg}, nil, map[uuid.UUID][]*ent.Profile{}, CatalogData{}, 10, &partials.CommonInfo{}).Render(ctx, &rendered))
	html := rendered.String()

	tbodyStart := strings.Index(html, "<tbody>")
	tbodyEnd := strings.Index(html, "</tbody>")
	require.True(t, tbodyStart > 0 && tbodyEnd > tbodyStart, "expected a table body in rendered output")
	tbodyContent := html[tbodyStart:tbodyEnd]

	tableEnd := strings.LastIndex(html, "</table>")
	require.Greater(t, tableEnd, 0, "expected table markup in rendered output")

	// Modal definitions must live after the table, never inside its body.
	id := pkg.ID.String()
	for _, modalID := range []string{
		"assign-package-modal-" + id,
		"edit-package-modal-" + id,
		"delete-package-modal-" + id,
	} {
		modalIDAttr := `id="` + modalID + `"`
		modalIdx := strings.Index(html, modalIDAttr)
		require.Greater(t, modalIdx, 0, "expected %s in rendered output", modalID)
		require.Greater(t, modalIdx, tableEnd, "%s must be rendered after </table>", modalID)
		require.NotContains(t, tbodyContent, modalIDAttr, "%s must not be rendered inside <tbody>", modalID)

		// The modal must be hidden by the committed stylesheet before UIkit
		// initializes it. Swapped HTMX content is not guaranteed to be mounted
		// by UIkit, so relying on the uk-modal attribute alone leaves the
		// dialog content in the normal flow and breaks the page layout.
		tagEnd := strings.Index(html[modalIdx:], ">")
		require.Greater(t, tagEnd, 0, "expected a complete tag for %s", modalID)
		modalTag := html[modalIdx : modalIdx+tagEnd+1]
		require.Contains(t, modalTag, `class="uk-modal"`, "%s must carry the static uk-modal class", modalID)
		require.Contains(t, modalTag, `uk-modal`, "%s must keep the uk-modal attribute for UIkit", modalID)
	}

	// The creation modal is part of the same swapped fragment and needs the
	// same static hiding class.
	newModalIdx := strings.Index(html, `id="new-package-modal"`)
	require.Greater(t, newModalIdx, 0, "expected the new package modal in rendered output")
	newModalTagEnd := strings.Index(html[newModalIdx:], ">")
	require.Greater(t, newModalTagEnd, 0)
	require.Contains(t, html[newModalIdx:newModalIdx+newModalTagEnd+1], `class="uk-modal"`)

	// Every data row must keep the same cell count as the header row.
	theadStart := strings.Index(html, "<thead>")
	theadEnd := strings.Index(html, "</thead>")
	require.True(t, theadStart > 0 && theadEnd > theadStart, "expected a table head in rendered output")
	headerCells := strings.Count(html[theadStart+len("<thead>"):theadEnd], "<th")
	require.Greater(t, headerCells, 0)

	rowSegments := strings.Split(tbodyContent, "<tr")
	var dataRows int
	for _, seg := range rowSegments {
		cells := strings.Count(seg, "<td")
		if cells == 0 {
			continue
		}
		dataRows++
		require.Equal(t, headerCells, cells, "each data row must have the same number of cells as the header")
	}
	require.Equal(t, 1, dataRows, "expected exactly one data row for a single filtered package")

	// The action buttons must stay in the same row as the package name.
	var nameRow string
	for _, seg := range rowSegments {
		if strings.Contains(seg, "MSI utility") {
			nameRow = seg
			break
		}
	}
	require.NotEmpty(t, nameRow, "expected the package name in a data row")
	for _, target := range []string{"assign", "edit", "delete"} {
		require.Contains(t, nameRow, `uk-toggle="target: #`+target+`-package-modal-`+id+`"`)
	}
}
