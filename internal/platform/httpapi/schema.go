package httpapi

import (
	"fmt"
	"path"
	"reflect"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// schemaName prefixes a type with its package, because several modules have a
// Summary or a ListResponse of their own.
//
// It rejects unnamed structs. Huma names them after the input type alone, and
// with equal names in several modules an operation can end up validating
// against the schema of another one.
func schemaName(t reflect.Type, hint string) string {
	name := huma.DefaultSchemaNamer(t, hint)

	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() == reflect.Struct && t.Name() == "" {
		panic(fmt.Sprintf("httpapi: %s needs a named type", name))
	}

	// Types of this package and predeclared ones keep their name.
	pkg := path.Base(t.PkgPath())
	if t.PkgPath() == "" || pkg == "httpapi" {
		return name
	}

	return strings.ToUpper(pkg[:1]) + pkg[1:] + name
}
