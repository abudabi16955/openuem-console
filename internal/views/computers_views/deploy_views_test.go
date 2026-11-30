package computers_views

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/invopop/ctxi18n"
	"github.com/labstack/echo/v4"
	"github.com/open-uem/ent"
	"github.com/open-uem/openuem-console/internal/views"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/open-uem/openuem-console/internal/views/partials"
	"github.com/stretchr/testify/require"
)

func TestDeploymentsTable_StructureModalsOutsideTableAndFallback(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	req := httptest.NewRequest(http.MethodGet, "/computers/test-agent/deploy", nil)
	ctx, err := ctxi18n.WithLocale(req.Context(), "en")
	require.NoError(t, err)
	req = req.WithContext(ctx)

	e := echo.New()
	echoCtx := e.NewContext(req, httptest.NewRecorder())

	now := time.Now()
	deployments := []*ent.Deployment{
		{
			ID:          42,
			PackageID:   "pkg-uuid-1234-5678-90ab",
			Name:        "", // empty name, should fallback to PackageID
			Failed:      true,
			MoreInfo:    "Fatal error: installation failed due to dependency conflict",
			Installed:   time.Time{},
			Updated:     time.Time{},
			Verified:    true,
		},
		{
			ID:          43,
			PackageID:   "pkg-uuid-normal",
			Name:        "Firefox",
			Failed:      false,
			Installed:   now,
			Updated:     now,
			Verified:    false,
		},
	}

	p := partials.NewPaginationAndSort(10)
	commonInfo := &partials.CommonInfo{
		Translator: views.GetTranslatorForDates(echoCtx),
	}

	var buf bytes.Buffer
	err = DeploymentsTable(echoCtx, p, "test-agent", deployments, 10, commonInfo).Render(ctx, &buf)
	require.NoError(t, err)

	html := buf.String()

	// 1. Table has uk-table-responsive and w-full
	require.Contains(t, html, `class="uk-table uk-table-divider uk-table-small uk-table-striped uk-table-responsive w-full"`)

	// 2. Fixed column widths
	require.Contains(t, html, `<th class="w-12">`)
	require.Contains(t, html, `<th class="w-auto">`)
	require.Contains(t, html, `<th class="w-36">`)
	require.Contains(t, html, `<th class="w-24 text-right">`)

	require.Contains(t, html, `<td class="w-12 text-center !align-middle">`)
	require.Contains(t, html, `<td class="w-auto !align-middle">`)
	require.Contains(t, html, `<td class="w-36 !align-middle">`)
	require.Contains(t, html, `<td class="w-24 text-right !align-middle">`)

	// 3. Fallback to PackageID when Name is empty
	require.Contains(t, html, "pkg-uuid-1234-5678-90ab")
	require.Contains(t, html, `<p class="uk-text-meta">pkg-uuid-1234-5678-90ab</p>`)

	// 4. Modals are placed outside <table>
	tableEndIdx := strings.Index(html, "</table>")
	require.True(t, tableEndIdx > 0, "expected </table> in rendered output")

	modalIdx := strings.Index(html, `id="deploy-error-modal-42"`)
	require.True(t, modalIdx > 0, "expected deploy-error-modal-42 in rendered output")
	require.True(t, modalIdx > tableEndIdx, "deploy-error-modal-42 must be placed after </table>, but was before")

	// Table body must NOT contain the modal
	tbodyStart := strings.Index(html, "<tbody>")
	tbodyEnd := strings.Index(html, "</tbody>")
	require.True(t, tbodyStart > 0 && tbodyEnd > tbodyStart)
	tbodyContent := html[tbodyStart:tbodyEnd]
	require.NotContains(t, tbodyContent, `id="deploy-error-modal-42"`)
	require.Contains(t, tbodyContent, `uk-toggle="target: #deploy-error-modal-42"`)
}
