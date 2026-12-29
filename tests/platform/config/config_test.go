package config_test

import (
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/config"
)

func TestDashboardSwitch(t *testing.T) {
	t.Setenv("SWELLFIN_DATABASE_URL", "postgres://localhost/unused")

	for _, test := range []struct {
		dashboard, valkey string
		headless, fails   bool
	}{
		{dashboard: "true", valkey: "redis://localhost"},
		{dashboard: "true", fails: true},
		{dashboard: "false", headless: true},
		{dashboard: "nope", valkey: "redis://localhost", fails: true},
	} {
		t.Setenv("SWELLFIN_DASHBOARD", test.dashboard)
		t.Setenv("SWELLFIN_VALKEY_URL", test.valkey)

		cfg, err := config.Load()
		if (err != nil) != test.fails || cfg.Headless != test.headless {
			t.Fatalf("%+v: headless %t, error %v", test, cfg.Headless, err)
		}
	}
}
