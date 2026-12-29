// Package httpapi holds what every HTTP API operation shares: the OpenAPI
// document, authentication, limits and the error format.
package httpapi

import (
	"net/http"
	"sync"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
)

// Prefix starts the path of every operation.
const Prefix = "/api/v1"

// Huma builds its own errors through a package variable. Replacing it once
// gives them the format of this API and drops the submitted values, which
// may be secrets.
var installErrors = sync.OnceFunc(func() {
	huma.NewError = newProblem
})

// New returns the API to register operations on and the handler that serves
// it below Prefix, together with the OpenAPI document.
func New(authenticate Authenticator) (huma.API, http.Handler) {
	installErrors()

	config := huma.DefaultConfig("swellfin API", "0.1.0")
	config.OpenAPIPath = "/api/openapi"
	// The documentation page would load scripts from a CDN.
	config.DocsPath = ""
	// No "$schema" fields and links: responses match the RPC ones.
	config.SchemasPath = ""
	config.CreateHooks = nil
	config.Components.Schemas = huma.NewMapRegistry("#/components/schemas/", schemaName)
	config.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		sessionScheme: {Type: "apiKey", In: "cookie", Name: "swellfin_session"},
		tokenScheme:   {Type: "http", Scheme: "bearer"},
	}
	config.Security = []map[string][]string{{sessionScheme: {}}, {tokenScheme: {}}}

	router := chi.NewRouter()
	api := humachi.New(router, config)
	api.UseMiddleware(handle(api, authenticate))

	// The session cookie is sent by the browser, so a foreign page must not
	// be able to change anything with it.
	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(denyCrossOrigin))

	return api, protection.Handler(router)
}
