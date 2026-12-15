// Package security provides password hashing, token handling and input validation.
package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters follow the OWASP Password Storage Cheat Sheet baseline
// (m=46 MiB, t=1, p=1). Tune upward for high-value systems and benchmark on
// your deployment hardware before changing.
const (
	argonMemory      uint32 = 47 * 1024
	argonTime        uint32 = 1
	argonThreads     uint8  = 1
	argonKeyLen      uint32 = 32
	argonKeyLenBytes        = 32
	argonSaltLen            = 16
)

const (
	minMemoryKiB uint32 = 8 * 1024
	maxMemoryKiB uint32 = 256 * 1024
	maxTime      uint32 = 10
	maxThreads   uint8  = 16
)

// HashPassword derives an Argon2id hash encoded as:
//
//	$argon2id$v=19$m=<memory>,t=<time>,p=<threads>$<salt>$<hash>
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword checks password against an encoded Argon2id hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parsed, err := parseHash(encoded)
	if err != nil {
		return false, err
	}
	derived := argon2.IDKey(
		[]byte(password),
		parsed.salt,
		parsed.time,
		parsed.memory,
		parsed.threads,
		argonKeyLen,
	)
	return subtle.ConstantTimeCompare(derived, parsed.hash) == 1, nil
}

type parsedHash struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	hash    []byte
}

func parseHash(encoded string) (*parsedHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, errors.New("invalid password hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return nil, errors.New("unsupported argon2 version")
	}
	var memory, iter uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iter, &threads); err != nil {
		return nil, errors.New("invalid argon2 parameters")
	}
	if memory < minMemoryKiB || memory > maxMemoryKiB {
		return nil, errors.New("argon2 memory parameter out of range")
	}
	if iter == 0 || iter > maxTime {
		return nil, errors.New("argon2 time parameter out of range")
	}
	if threads == 0 || threads > maxThreads {
		return nil, errors.New("argon2 parallelism parameter out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return nil, errors.New("invalid argon2 salt")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) != argonKeyLenBytes {
		return nil, errors.New("invalid argon2 hash length")
	}
	return &parsedHash{memory: memory, time: iter, threads: threads, salt: salt, hash: hash}, nil
}
