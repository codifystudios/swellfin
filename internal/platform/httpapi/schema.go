package httpapi

import (
	"path"
	"reflect"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// schemaName prefixes a type with its package, because several modules have a
// Summary or a ListResponse of their own.
func schemaName(t reflect.Type, hint string) string {
	name := huma.DefaultSchemaNamer(t, hint)

	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	// Types of this package and unnamed ones keep their name.
	pkg := path.Base(t.PkgPath())
	if t.PkgPath() == "" || pkg == "httpapi" {
		return name
	}

	return strings.ToUpper(pkg[:1]) + pkg[1:] + name
}
