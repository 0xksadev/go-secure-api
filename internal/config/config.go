// Package config loads and validates runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
	EnvTest        = "test"
)

// Config holds validated application configuration.
type Config struct {
	Env                string
	HTTPAddr           string
	JWTSecret          []byte
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	RateLimitPerMin    int
	LoginRatePerMin    int
	TrustProxy         bool
	CORSAllowedOrigins []string

	ShutdownTimeout   time.Duration
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxBodyBytes      int64
}

// Load reads configuration from the process environment.
func Load() (*Config, error) {
	return LoadFrom(os.Getenv)
}

// LoadFrom reads configuration using the supplied getter (useful in tests).
func LoadFrom(get func(string) string) (*Config, error) {
	cfg := &Config{
		Env:               valueOr(get("APP_ENV"), EnvDevelopment),
		HTTPAddr:          valueOr(get("HTTP_ADDR"), ":8080"),
		AccessTokenTTL:    15 * time.Minute,
		RefreshTokenTTL:   7 * 24 * time.Hour,
		RateLimitPerMin:   120,
		LoginRatePerMin:   10,
		ShutdownTimeout:   10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxBodyBytes:      1 << 20, // 1 MiB
	}

	switch cfg.Env {
	case EnvDevelopment, EnvProduction, EnvTest:
	default:
		return nil, fmt.Errorf("APP_ENV must be one of development, production, test (got %q)", cfg.Env)
	}

	secret := get("JWT_SECRET")
	if len(secret) < 32 {
		return nil, errors.New("JWT_SECRET must be set and at least 32 bytes long")
	}
	if strings.TrimSpace(secret) != secret {
		return nil, errors.New("JWT_SECRET must not contain leading or trailing whitespace")
	}
	cfg.JWTSecret = []byte(secret)

	var err error
	if raw := get("ACCESS_TOKEN_TTL"); raw != "" {
		if cfg.AccessTokenTTL, err = time.ParseDuration(raw); err != nil || cfg.AccessTokenTTL <= 0 {
			return nil, errors.New("ACCESS_TOKEN_TTL must be a positive duration (e.g. 15m)")
		}
	}
	if raw := get("REFRESH_TOKEN_TTL"); raw != "" {
		if cfg.RefreshTokenTTL, err = time.ParseDuration(raw); err != nil || cfg.RefreshTokenTTL <= 0 {
			return nil, errors.New("REFRESH_TOKEN_TTL must be a positive duration (e.g. 168h)")
		}
	}
	if cfg.AccessTokenTTL >= cfg.RefreshTokenTTL {
		return nil, errors.New("ACCESS_TOKEN_TTL must be shorter than REFRESH_TOKEN_TTL")
	}

	if raw := get("RATE_LIMIT_PER_MINUTE"); raw != "" {
		if cfg.RateLimitPerMin, err = strconv.Atoi(raw); err != nil || cfg.RateLimitPerMin <= 0 {
			return nil, errors.New("RATE_LIMIT_PER_MINUTE must be a positive integer")
		}
	}
	if raw := get("LOGIN_RATE_LIMIT_PER_MINUTE"); raw != "" {
		if cfg.LoginRatePerMin, err = strconv.Atoi(raw); err != nil || cfg.LoginRatePerMin <= 0 {
			return nil, errors.New("LOGIN_RATE_LIMIT_PER_MINUTE must be a positive integer")
		}
	}
	if raw := get("TRUST_PROXY"); raw != "" {
		if cfg.TrustProxy, err = strconv.ParseBool(raw); err != nil {
			return nil, errors.New("TRUST_PROXY must be true or false")
		}
	}
	if raw := get("CORS_ALLOWED_ORIGINS"); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			origin := strings.TrimSpace(item)
			if origin == "" {
				continue
			}
			if origin == "*" {
				return nil, errors.New("CORS_ALLOWED_ORIGINS must not contain a wildcard origin")
			}
			if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://") {
				return nil, fmt.Errorf("CORS_ALLOWED_ORIGINS entry %q must start with http:// or https://", origin)
			}
			cfg.CORSAllowedOrigins = append(cfg.CORSAllowedOrigins, origin)
		}
	}
	if raw := get("MAX_BODY_BYTES"); raw != "" {
		size, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || size < 1024 || size > 16<<20 {
			return nil, errors.New("MAX_BODY_BYTES must be between 1024 and 16777216")
		}
		cfg.MaxBodyBytes = size
	}
	return cfg, nil
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
