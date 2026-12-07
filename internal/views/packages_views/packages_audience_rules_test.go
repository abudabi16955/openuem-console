package packages_views

import (
	"bytes"
	"context"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/invopop/ctxi18n"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/stretchr/testify/require"
)

func renderAudienceFields(t *testing.T, scope string, zip bool) string {
	t.Helper()
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	ctx, err := ctxi18n.WithLocale(context.Background(), "en")
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, PackageAudienceFields(scope, map[string]bool{}, nil, zip, false).Render(ctx, &out))
	return out.String()
}

var noneRadio = regexp.MustCompile(`<input[^>]*value="none"[^>]*>`)
var zipReason = regexp.MustCompile(`<p data-role="zip-audience-reason"[^>]*>`)

// B-09: ZIP/script packages cannot be delivered by a profile, so "nobody" is disabled with a visible reason.
func TestAudienceFieldsDisableNobodyForZIP(t *testing.T) {
	zip := renderAudienceFields(t, "none", true)
	radio := noneRadio.FindString(zip)
	require.NotEmpty(t, radio)
	require.Contains(t, radio, "disabled")
	require.NotContains(t, radio, "checked", "a disabled option cannot be the preselected one")
	reason := zipReason.FindString(zip)
	require.NotEmpty(t, reason)
	require.NotContains(t, reason, "hidden", "the reason is visible for a ZIP package")
	require.Contains(t, zip, "ZIP/script packages cannot be assigned to a profile")

	other := renderAudienceFields(t, "none", false)
	require.NotContains(t, noneRadio.FindString(other), "disabled")
	require.Contains(t, noneRadio.FindString(other), "checked")
	require.Contains(t, zipReason.FindString(other), "hidden", "the reason stays hidden for other types")
}

// B-08: the audience form tells the operator that the portal does not uninstall.
func TestAudienceFieldsExplainUninstallGoesThroughConsole(t *testing.T) {
	for _, zip := range []bool{false, true} {
		html := renderAudienceFields(t, "all", zip)
		require.Contains(t, html, `data-role="uninstall-note"`)
		require.Contains(t, html, "Uninstalling is done from the console")
	}
}

// B-09: the table cannot remove a ZIP package from the portal either; an MSI row still can.
func TestRemoveFromSelfServiceDisabledForZIP(t *testing.T) {
	mk := func(name string, pt selfservicepackage.PackageType) *ent.SelfServicePackage {
		return &ent.SelfServicePackage{ID: uuid.New(), Name: name, Category: "General", Enabled: true,
			PackageType: pt, SourceType: selfservicepackage.SourceTypeUpload, FilePath: "f.bin",
			SelfServiceAll: true, ExecutionContext: selfservicepackage.ExecutionContextSystem}
	}
	zip, msi := mk("Zip row", selfservicepackage.PackageTypeZip), mk("Msi row", selfservicepackage.PackageTypeMsi)
	html := renderCatalog(t, []*ent.SelfServicePackage{zip, msi}, nil, CatalogData{})

	zipRow := rowFor(t, html, "Zip row")
	require.NotContains(t, zipRow, "target: #audience-remove-modal-", "no way to open the remove dialog for a ZIP")
	require.Regexp(t, `<button type="button" disabled title="ZIP/script packages cannot be assigned to a profile, so they must be offered to all or selected agents\.`, zipRow)

	require.Contains(t, rowFor(t, html, "Msi row"), "target: #audience-remove-modal-"+msi.ID.String())
}
