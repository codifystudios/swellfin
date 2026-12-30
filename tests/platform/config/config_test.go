package config_test

import (
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/config"
)

func TestDashboardSwitch(t *testing.T) {
	t.Setenv("SWELLFIN_DATABASE_URL", "postgres://localhost/unused")

	for _, test := range []struct {
		dashboard       string
		headless, fails bool
	}{
		{dashboard: "true"},
		{dashboard: "false", headless: true},
		{dashboard: "nope", fails: true},
	} {
		t.Setenv("SWELLFIN_DASHBOARD", test.dashboard)

		cfg, err := config.Load()
		if (err != nil) != test.fails || cfg.Headless != test.headless {
			t.Fatalf("%+v: headless %t, error %v", test, cfg.Headless, err)
		}
	}
}

func TestHeadlessNeedsTLSOffLoopback(t *testing.T) {
	t.Setenv("SWELLFIN_DATABASE_URL", "postgres://localhost/unused")

	for _, test := range []struct {
		dashboard, address, cert, key string
		fails                         bool
	}{
		{dashboard: "false", address: "127.0.0.1:8080"},
		{dashboard: "false", address: "[::1]:8080"},
		{dashboard: "false", address: "localhost:8080"},
		{dashboard: "false", address: ":8080", fails: true},
		{dashboard: "false", address: "0.0.0.0:8080", fails: true},
		{dashboard: "false", address: "0.0.0.0:8080", cert: "a", key: "b"},
		{dashboard: "false", address: "0.0.0.0:8080", cert: "a", fails: true},
		{dashboard: "true", address: "127.0.0.1:8080", cert: "a", key: "b", fails: true},
		{dashboard: "true", address: "0.0.0.0:8080"},
	} {
		t.Setenv("SWELLFIN_DASHBOARD", test.dashboard)
		t.Setenv("SWELLFIN_HTTP_ADDR", test.address)
		t.Setenv("SWELLFIN_TLS_CERT_FILE", test.cert)
		t.Setenv("SWELLFIN_TLS_KEY_FILE", test.key)

		if _, err := config.Load(); (err != nil) != test.fails {
			t.Fatalf("%+v: %v", test, err)
		}
	}
}
