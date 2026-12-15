package config

import (
	"strings"
	"testing"
	"time"
)

func envGetter(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func baseEnv() map[string]string {
	return map[string]string{"JWT_SECRET": strings.Repeat("s", 32)}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFrom(envGetter(baseEnv()))
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.Env != EnvDevelopment || cfg.HTTPAddr != ":8080" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.AccessTokenTTL != 15*time.Minute || cfg.RefreshTokenTTL != 168*time.Hour {
		t.Fatalf("unexpected token TTLs: %v %v", cfg.AccessTokenTTL, cfg.RefreshTokenTTL)
	}
	if cfg.RateLimitPerMin != 120 || cfg.LoginRatePerMin != 10 {
		t.Fatalf("unexpected limits: %d %d", cfg.RateLimitPerMin, cfg.LoginRatePerMin)
	}
	if cfg.TrustProxy || len(cfg.CORSAllowedOrigins) != 0 || cfg.MaxBodyBytes != 1<<20 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadOverrides(t *testing.T) {
	env := baseEnv()
	env["APP_ENV"] = "production"
	env["HTTP_ADDR"] = "127.0.0.1:9090"
	env["ACCESS_TOKEN_TTL"] = "10m"
	env["REFRESH_TOKEN_TTL"] = "24h"
	env["RATE_LIMIT_PER_MINUTE"] = "30"
	env["LOGIN_RATE_LIMIT_PER_MINUTE"] = "5"
	env["TRUST_PROXY"] = "true"
	env["CORS_ALLOWED_ORIGINS"] = "https://app.example.com, http://localhost:3000"
	env["MAX_BODY_BYTES"] = "2048"
	cfg, err := LoadFrom(envGetter(env))
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.Env != EnvProduction || cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.AccessTokenTTL != 10*time.Minute || cfg.RefreshTokenTTL != 24*time.Hour {
		t.Fatalf("unexpected TTLs: %v %v", cfg.AccessTokenTTL, cfg.RefreshTokenTTL)
	}
	if cfg.RateLimitPerMin != 30 || cfg.LoginRatePerMin != 5 || !cfg.TrustProxy {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
	if len(cfg.CORSAllowedOrigins) != 2 || cfg.CORSAllowedOrigins[0] != "https://app.example.com" {
		t.Fatalf("unexpected CORS origins: %v", cfg.CORSAllowedOrigins)
	}
	if cfg.MaxBodyBytes != 2048 {
		t.Fatalf("unexpected max body: %d", cfg.MaxBodyBytes)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[string]string)
	}{
		{"missing secret", func(m map[string]string) { delete(m, "JWT_SECRET") }},
		{"short secret", func(m map[string]string) { m["JWT_SECRET"] = "too-short" }},
		{"secret whitespace", func(m map[string]string) { m["JWT_SECRET"] = " " + strings.Repeat("s", 32) }},
		{"bad env", func(m map[string]string) { m["APP_ENV"] = "staging" }},
		{"bad access ttl", func(m map[string]string) { m["ACCESS_TOKEN_TTL"] = "nope" }},
		{"zero access ttl", func(m map[string]string) { m["ACCESS_TOKEN_TTL"] = "0s" }},
		{"bad refresh ttl", func(m map[string]string) { m["REFRESH_TOKEN_TTL"] = "-1h" }},
		{"access longer than refresh", func(m map[string]string) {
			m["ACCESS_TOKEN_TTL"] = "48h"
			m["REFRESH_TOKEN_TTL"] = "24h"
		}},
		{"bad rate limit", func(m map[string]string) { m["RATE_LIMIT_PER_MINUTE"] = "0" }},
		{"bad login rate limit", func(m map[string]string) { m["LOGIN_RATE_LIMIT_PER_MINUTE"] = "abc" }},
		{"bad trust proxy", func(m map[string]string) { m["TRUST_PROXY"] = "maybe" }},
		{"cors wildcard", func(m map[string]string) { m["CORS_ALLOWED_ORIGINS"] = "*" }},
		{"cors bad scheme", func(m map[string]string) { m["CORS_ALLOWED_ORIGINS"] = "app.example.com" }},
		{"max body too small", func(m map[string]string) { m["MAX_BODY_BYTES"] = "100" }},
		{"max body too large", func(m map[string]string) { m["MAX_BODY_BYTES"] = "999999999" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv()
			tc.edit(env)
			if _, err := LoadFrom(envGetter(env)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
