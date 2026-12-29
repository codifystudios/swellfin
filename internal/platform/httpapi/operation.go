package httpapi

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"
)

// NewOperation describes an operation on the resources of a workspace.
func NewOperation(tag, id, method, path, summary string) huma.Operation {
	return huma.Operation{
		OperationID:  id,
		Method:       method,
		Path:         path,
		Summary:      summary,
		Tags:         []string{tag},
		MaxBodyBytes: MaxBodyBytes,
		Errors: []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
			http.StatusConflict,
			http.StatusInternalServerError,
		},
	}
}

// SessionOnly documents that services cannot use an operation. The module has
// to enforce it.
func SessionOnly(operation huma.Operation) huma.Operation {
	operation.Security = []map[string][]string{{sessionScheme: {}}}

	return operation
}
