package security

import (
	"net/mail"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

var (
	emailLocalRe = regexp.MustCompile("^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
	emailLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Common passwords blocklist (lowercased). In production back this with a
// breached-password dataset / k-anonymity API; the interface stays the same.
var commonPasswords = map[string]struct{}{
	"password1234":  {},
	"123456789012":  {},
	"qwertyuiop12":  {},
	"letmein12345":  {},
	"welcome12345":  {},
	"admin1234567":  {},
	"iloveyou1234":  {},
	"changeme1234":  {},
	"passw0rd1234":  {},
	"secret123456":  {},
	"111111111111":  {},
	"abcdefghijkl":  {},
	"qwerty123456":  {},
	"p@ssw0rd1234":  {},
	"password1!234": {},
}

// NormalizeEmail trims and lowercases an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ValidateEmail checks syntax and length limits, returning a ValidationError on failure.
func ValidateEmail(email string) error {
	if email == "" {
		return &domain.ValidationError{Field: "email", Message: "email is required"}
	}
	if len(email) > 254 {
		return &domain.ValidationError{Field: "email", Message: "email must be at most 254 characters"}
	}
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return &domain.ValidationError{Field: "email", Message: "email is invalid"}
	}
	local, domainPart := email[:at], email[at+1:]
	if len(local) > 64 || strings.Contains(local, "..") || !emailLocalRe.MatchString(local) {
		return &domain.ValidationError{Field: "email", Message: "email is invalid"}
	}
	labels := strings.Split(domainPart, ".")
	if len(labels) < 2 {
		return &domain.ValidationError{Field: "email", Message: "email is invalid"}
	}
	for _, label := range labels {
		if !emailLabelRe.MatchString(label) {
			return &domain.ValidationError{Field: "email", Message: "email is invalid"}
		}
	}
	if _, err := mail.ParseAddress(email); err != nil {
		return &domain.ValidationError{Field: "email", Message: "email is invalid"}
	}
	return nil
}

// ValidatePassword enforces NIST SP 800-63B-style rules: length first, no
// mandatory composition rules, reject common/known weak values and context words.
func ValidatePassword(password, email string) error {
	runeCount := utf8.RuneCountInString(password)
	if runeCount < 12 {
		return &domain.ValidationError{Field: "password", Message: "password must be at least 12 characters"}
	}
	if runeCount > 128 || len(password) > 512 {
		return &domain.ValidationError{Field: "password", Message: "password must be at most 128 characters"}
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return &domain.ValidationError{Field: "password", Message: "password must not contain control characters"}
		}
	}
	lowered := strings.ToLower(password)
	if _, weak := commonPasswords[lowered]; weak {
		return &domain.ValidationError{Field: "password", Message: "password is too common; choose a longer unique passphrase"}
	}
	if isSingleRepeatedRune(password) {
		return &domain.ValidationError{Field: "password", Message: "password is too weak"}
	}
	normalizedEmail := NormalizeEmail(email)
	if normalizedEmail != "" {
		if lowered == normalizedEmail {
			return &domain.ValidationError{Field: "password", Message: "password must not equal the email address"}
		}
		if at := strings.IndexByte(normalizedEmail, '@'); at >= 4 && lowered == normalizedEmail[:at] {
			return &domain.ValidationError{Field: "password", Message: "password must not equal the email local part"}
		}
	}
	return nil
}

func isSingleRepeatedRune(value string) bool {
	var first rune
	for index, r := range value {
		if index == 0 {
			first = r
			continue
		}
		if r != first {
			return false
		}
	}
	return true
}
