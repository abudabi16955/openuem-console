package partials

import (
	"bytes"
	"context"
	"testing"

	"github.com/invopop/ctxi18n"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/stretchr/testify/require"
)

func TestSoftwarePackageDescription_TruncationAndFallback(t *testing.T) {
	require.NoError(t, ctxi18n.LoadWithDefault(locales.Content, "en"))
	ctx, err := ctxi18n.WithLocale(context.Background(), "en")
	require.NoError(t, err)

	var buf bytes.Buffer
	err = SoftwarePackageDescription("12345678-abcd-ef01-2345-6789abcdef01", "", "", true).Render(ctx, &buf)
	require.NoError(t, err)

	html := buf.String()

	// Must NOT contain invalid classes from Tailwind that don't exist in main.css
	require.NotRegexp(t, `(\s|^)truncate(\s|")`, html)
	require.NotContains(t, html, "max-w-[200px]")

	// Must contain uk-text-truncate and style with max-width and nowrap
	require.Contains(t, html, "uk-text-truncate")
	require.Contains(t, html, `style="max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"`)

	// Fallback to packageID when packageName is empty
	require.Contains(t, html, "<p>12345678-abcd-ef01-2345-6789abcdef01</p>")
	require.Contains(t, html, `title="12345678-abcd-ef01-2345-6789abcdef01"`)
}
