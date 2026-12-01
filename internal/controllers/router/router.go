package router

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	session "github.com/canidam/echo-scs-session"
	"github.com/invopop/ctxi18n"
	"github.com/labstack/echo/v4"
	mw "github.com/labstack/echo/v4/middleware"
	"github.com/open-uem/openuem-console/internal/controllers/router/middleware"
	"github.com/open-uem/openuem-console/internal/controllers/sessions"
	"github.com/open-uem/openuem-console/internal/views"
	"github.com/open-uem/openuem-console/internal/views/locales"
	"github.com/open-uem/utils"
)

func New(s *sessions.SessionManager, server, port, maxUploadSize string) *echo.Echo {

	e := echo.New()

	cwd, err := utils.GetWd()
	if err != nil {
		log.Fatalf("[FATAL]: could not get working directory: %v", err)
	}

	// Static Assets
	assetsPath := staticAssets(e, cwd)

	// Favicon
	faviconHandler(e, assetsPath)

	// Add i18n middleware
	if err := ctxi18n.LoadWithDefault(locales.Content, "en"); err != nil {
		log.Fatalf("[FATAL]: could not load translations: %v", err)
	}
	e.Use(middleware.GetLocale)

	// Limit uploads
	e.Use(mw.BodyLimit(maxUploadSize))

	// Add CORS middleware
	e.Use(mw.CORSWithConfig(mw.CORSConfig{
		AllowOrigins: []string{fmt.Sprintf("https://%s:%s", server, port)},
		AllowHeaders: []string{echo.HeaderOrigin, echo.HeaderContentType, echo.HeaderAccept},
	}))

	// Add CSRF middleware
	e.Use(mw.CSRFWithConfig(mw.CSRFConfig{
		TokenLookup:    "cookie:_csrf",
		CookiePath:     "/",
		CookieSecure:   true,
		CookieHTTPOnly: true,
		CookieSameSite: http.SameSiteStrictMode,
	}))

	// Add sessions middleware
	e.Use(session.LoadAndSave(s.Manager))

	// Custom HTTP Error Handler
	e.HTTPErrorHandler = customHTTPErrorHandler

	// Debug - enable logger
	// e.Use(mw.Logger())

	return e
}

func faviconHandler(e *echo.Echo, assetsPath string) string {

	// TODO - Replace with a better cache approach like immutable
	// nosniff + no-cache
	customHeaderMw := func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			c.Response().Header().Set(echo.HeaderXContentTypeOptions, "nosniff")
			c.Response().Header().Set(echo.HeaderCacheControl, "no-cache")
			return next(c)
		}
	}

	e.Add(http.MethodGet, "/favicon.ico", echo.StaticFileHandler("favicon.ico", os.DirFS(assetsPath)), customHeaderMw)

	return assetsPath
}

func staticAssets(e *echo.Echo, cwd string) string {
	var assetsPath string

	// Static assets + Headers (Ref: https://github.com/labstack/echo/issues/1902#issuecomment-2435145166)
	if strings.HasSuffix(cwd, "tmp") {
		// DEVEL
		assetsPath = filepath.Join(filepath.Dir(cwd), "assets")
	} else {
		assetsPath = filepath.Join(cwd, "assets")
	}

	// TODO Etag middleware so no-cache can make use of no-cache
	// Ref: https://github.com/pablor21/echo-etag
	// There's an issue when using Caddy as reverse proxy ("unexpected EOF")
	// Disable until we find if the issue is with the middleware or with Caddy
	// e.Use(etag.Etag())

	// nosniff + no-cache
	customHeaderMw := func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			c.Response().Header().Set(echo.HeaderXContentTypeOptions, "nosniff")
			c.Response().Header().Set(echo.HeaderCacheControl, "no-cache")
			return next(c)
		}
	}

	e.Add(http.MethodGet, "/assets*", echo.StaticDirectoryHandler(os.DirFS(assetsPath), false), customHeaderMw)

	return assetsPath
}

func customHTTPErrorHandler(err error, c echo.Context) {
	// The response may already have been written (for example an upgraded
	// connection or a partially streamed download), in which case the status
	// can no longer be changed.
	if c.Response().Committed {
		return
	}

	he, ok := err.(*echo.HTTPError)
	if !ok {
		c.Logger().Error(err)
		he = echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	code := he.Code
	message := http.StatusText(code)
	if m, isString := he.Message.(string); isString && m != "" {
		message = m
	} else if he.Message != nil && !isString {
		message = fmt.Sprintf("%v", he.Message)
	}

	// API clients (the endpoint agent and other integrations) expect a real
	// status code and a machine readable JSON body, never an HTML error page
	// served with HTTP 200.
	if strings.HasPrefix(c.Request().URL.Path, "/api/") {
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSONCharsetUTF8)
		if err := c.JSON(code, map[string]string{"message": message}); err != nil {
			c.Logger().Error(err)
		}
		return
	}

	switch code {
	case http.StatusNotFound:
		message = "Page Not Found"
	case http.StatusInternalServerError:
		if message == "" {
			message = "Internal server error"
		}
	case http.StatusUnauthorized:
		if message == "" {
			message = "Unauthorized Access"
		}
	case http.StatusTooManyRequests:
		message = "Too many requests, try again later"
	case http.StatusForbidden:
		if message == "" {
			message = "Forbidden"
		}
	case http.StatusMethodNotAllowed:
		message = "Method Not Allowed"
	case http.StatusRequestEntityTooLarge:
		message = "Request Entity Too Large"
	}

	// Commit the status code before templ writes the body to the raw writer.
	// Without this the browser and API clients always see HTTP 200.
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMETextHTMLCharsetUTF8)
	c.Response().WriteHeader(code)
	if err := views.ErrorPage(strconv.Itoa(code), message).Render(c.Request().Context(), c.Response().Writer); err != nil {
		c.Logger().Error(err)
	}
}
