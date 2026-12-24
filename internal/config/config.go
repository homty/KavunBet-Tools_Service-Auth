package config

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"kavunbet-tools/auth-service/internal/domain"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	LoginPolicy       domain.LoginPolicy
	HTTPPort          string
	DatabaseURL       string
	JWTPrivateKeyFile string
	JWTPrivateKey     ed25519.PrivateKey
	AccessJWTTTL      time.Duration
}

func Load() (*Config, error) {
	_ = godotenv.Load(".env")
	httpPort := os.Getenv("HTTP_PORT")
	if httpPort == "" {
		httpPort = "3001"
	}

	databaseURL, err := requiredValue("DATABASE_URL")
	if err != nil {
		return nil, err
	}
	policy, err := loadLoginPolicy()
	if err != nil {
		return nil, err
	}
	jwtPrivateKeyFile := os.Getenv("JWT_PRIVATE_KEY_FILE")
	return &Config{
		LoginPolicy:       policy,
		HTTPPort:          httpPort,
		DatabaseURL:       databaseURL,
		JWTPrivateKeyFile: jwtPrivateKeyFile,
		AccessJWTTTL:      15 * time.Minute,
	}, nil

}

// requiredValue reads a setting directly or from a Compose/Docker secret file.
// Supplying both forms is rejected so the effective configuration is explicit.
func requiredValue(name string) (string, error) {
	value := os.Getenv(name)
	path := os.Getenv(name + "_FILE")
	if value != "" && path != "" {
		return "", fmt.Errorf("only one of %s or %s_FILE may be set", name, name)
	}
	if path != "" {
		contents, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", name, err)
		}
		value = strings.TrimSpace(string(contents))
	}
	if value == "" {
		return "", fmt.Errorf("%s or %s_FILE environment variable is required", name, name)
	}
	return value, nil
}

func LoadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("JWT_PRIVATE_KEY_FILE environment variable is required")
	}

	encodedKey, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read JWT private key: %w", err)
	}
	block, _ := pem.Decode(encodedKey)
	if block == nil {
		return nil, fmt.Errorf("decode JWT private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse JWT private key: %w", err)
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("JWT private key must be Ed25519")
	}
	return privateKey, nil
}

func loadLoginPolicy() (domain.LoginPolicy, error) {
	p := domain.DefaultLoginPolicy()
	if raw, ok := os.LookupEnv("LOGIN_MAX_ATTEMPTS"); ok {
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || n < 1 {
			return p, fmt.Errorf("LOGIN_MAX_ATTEMPTS must be a positive 32-bit integer")
		}
		p.MaxAttempts = int(n)
	}
	for key, target := range map[string]*time.Duration{"LOGIN_WINDOW": &p.Window, "LOGIN_LOCK_DURATION": &p.LockDuration} {
		if raw, ok := os.LookupEnv(key); ok {
			d, err := time.ParseDuration(raw)
			if err != nil || d < time.Second {
				return p, fmt.Errorf("%s must be a duration of at least 1s", key)
			}
			*target = d
		}
	}
	return p, nil
}
