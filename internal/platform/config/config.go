package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type LoggingConfig struct {
	Level  string
	Format string
}

type Config struct {
	HTTPAddress         string
	DatabaseURL         string
	ValkeyURL           string
	SessionCookieSecure bool
	// Headless serves the HTTP API with service tokens only, without Valkey.
	Headless bool
	// TLSCertFile and TLSKeyFile make the headless server speak TLS.
	TLSCertFile string
	TLSKeyFile  string
	Logging     LoggingConfig
	Secrets     SecretsConfig
}

func loadEnvironment() error {
	if err := godotenv.Load(); err != nil &&
		!errors.Is(err, os.ErrNotExist) {
		return err
	}

	return nil
}

func loggingFromEnv() LoggingConfig {
	return LoggingConfig{
		Level:  os.Getenv("SWELLFIN_LOG_LEVEL"),
		Format: os.Getenv("SWELLFIN_LOG_FORMAT"),
	}
}

func LoadLogging() (LoggingConfig, error) {
	if err := loadEnvironment(); err != nil {
		return LoggingConfig{}, err
	}

	return loggingFromEnv(), nil
}

func Load() (Config, error) {
	if err := loadEnvironment(); err != nil {
		return Config{}, err
	}

	cfg := Config{
		HTTPAddress:         os.Getenv("SWELLFIN_HTTP_ADDR"),
		DatabaseURL:         os.Getenv("SWELLFIN_DATABASE_URL"),
		ValkeyURL:           os.Getenv("SWELLFIN_VALKEY_URL"),
		SessionCookieSecure: true,
		Logging:             loggingFromEnv(),
		Secrets:             secretsFromEnv(os.Getenv),
		TLSCertFile:         os.Getenv("SWELLFIN_TLS_CERT_FILE"),
		TLSKeyFile:          os.Getenv("SWELLFIN_TLS_KEY_FILE"),
	}

	if cfg.HTTPAddress == "" {
		cfg.HTTPAddress = "127.0.0.1:8080"
	}

	if cfg.DatabaseURL == "" {
		return Config{}, errors.New(
			"SWELLFIN_DATABASE_URL is required",
		)
	}

	if value, exists := os.LookupEnv("SWELLFIN_DASHBOARD"); exists {
		dashboard, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SWELLFIN_DASHBOARD: %w", err)
		}

		cfg.Headless = !dashboard
	}

	if err := cfg.validateTransport(); err != nil {
		return Config{}, err
	}

	if !cfg.Headless && cfg.ValkeyURL == "" {
		return Config{}, errors.New(
			"SWELLFIN_VALKEY_URL is required",
		)
	}

	if value, exists := os.LookupEnv(
		"SWELLFIN_SESSION_COOKIE_SECURE",
	); exists {
		secure, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, fmt.Errorf(
				"invalid SWELLFIN_SESSION_COOKIE_SECURE: %w",
				err,
			)
		}

		cfg.SessionCookieSecure = secure
	}

	return cfg, nil
}

// validateTransport keeps tokens off the network in plain text.
func (c Config) validateTransport() error {
	withTLS := c.TLSCertFile != "" || c.TLSKeyFile != ""

	switch {
	case withTLS && (c.TLSCertFile == "" || c.TLSKeyFile == ""):
		return errors.New("SWELLFIN_TLS_CERT_FILE and SWELLFIN_TLS_KEY_FILE belong together")
	case withTLS && !c.Headless:
		// Browsers do not know ML-DSA certificates yet.
		return errors.New("SWELLFIN_TLS_CERT_FILE needs SWELLFIN_DASHBOARD=false")
	case c.Headless && !withTLS && !loopback(c.HTTPAddress):
		return errors.New("without TLS a headless server listens on a loopback address only")
	default:
		return nil
	}
}

func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}

	ip := net.ParseIP(host)

	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
