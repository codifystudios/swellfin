// Command openapi prints the OpenAPI document the web client is generated from.
package main

import (
	"log"
	"os"

	"github.com/codify-studios/swellfin/internal/app"
)

func main() {
	document, err := app.OpenAPI()
	if err != nil {
		log.Fatal(err)
	}

	if _, err := os.Stdout.Write(document); err != nil {
		log.Fatal(err)
	}
}
