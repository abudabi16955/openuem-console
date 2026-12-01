package router

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func runErrorHandler(t *testing.T, path string, err error) *httptest.ResponseRecorder {
	t.Helper()
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	customHTTPErrorHandler(err, c)
	return rec
}

func TestCustomHTTPErrorHandlerPreservesAPIStatusAndReturnsJSON(t *testing.T) {
	cases := []struct {
		name        string
		err         error
		wantCode    int
		wantMessage string
	}{
		{
			name:        "unauthorized",
			err:         echo.NewHTTPError(http.StatusUnauthorized, "Unauthorized"),
			wantCode:    http.StatusUnauthorized,
			wantMessage: "Unauthorized",
		},
		{
			name:        "not found",
			err:         echo.NewHTTPError(http.StatusNotFound, "Not Found"),
			wantCode:    http.StatusNotFound,
			wantMessage: "Not Found",
		},
		{
			name:        "internal error",
			err:         echo.NewHTTPError(http.StatusInternalServerError, "Could not retrieve packages"),
			wantCode:    http.StatusInternalServerError,
			wantMessage: "Could not retrieve packages",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := runErrorHandler(t, "/api/v1/packages", tc.err)
			require.Equal(t, tc.wantCode, rec.Code)
			require.Contains(t, rec.Header().Get(echo.HeaderContentType), echo.MIMEApplicationJSON)
			require.Contains(t, rec.Body.String(), `"message":"`+tc.wantMessage+`"`)
			require.NotContains(t, rec.Body.String(), "<html")
		})
	}
}

func TestCustomHTTPErrorHandlerReturnsHTTPErrorForBrowserPages(t *testing.T) {
	rec := runErrorHandler(t, "/software/packages", echo.NewHTTPError(http.StatusNotFound, "Page Not Found"))
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Contains(t, rec.Header().Get(echo.HeaderContentType), echo.MIMETextHTML)
	require.Contains(t, rec.Body.String(), "Page Not Found")
}

func TestCustomHTTPErrorHandlerMapsInternalErrorsTo500(t *testing.T) {
	rec := runErrorHandler(t, "/software/packages", errors.New("boom"))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.True(t, strings.Contains(rec.Body.String(), "OpenUEM"), "expected an error page")
}

func TestCustomHTTPErrorHandlerKeepsUnknownStatusCodes(t *testing.T) {
	rec := runErrorHandler(t, "/software/packages", echo.NewHTTPError(http.StatusTeapot, "Short and stout"))
	require.Equal(t, http.StatusTeapot, rec.Code)
	require.Contains(t, rec.Body.String(), "Short and stout")
}
