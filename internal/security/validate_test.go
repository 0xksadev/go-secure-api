package security

import "testing"

func TestValidateEmail(t *testing.T) {
	valid := []string{
		"kevin@example.com",
		"user.name+tag@sub.example.co.id",
		"a_b-c@example.test",
	}
	for _, email := range valid {
		if err := ValidateEmail(email); err != nil {
			t.Errorf("expected %q to be valid, got %v", email, err)
		}
	}
	invalid := []string{
		"",
		"no-at-sign",
		"a@b",
		"User@Example.com",
		"a@b..com",
		"a..b@example.com",
		"a@-example.com",
		"a@example-.com",
		"a b@example.com",
		"<script>@example.com",
	}
	for _, email := range invalid {
		if err := ValidateEmail(email); err == nil {
			t.Errorf("expected %q to be invalid", email)
		}
	}
	if got := NormalizeEmail("  Mixed.Case@Example.TEST "); got != "mixed.case@example.test" {
		t.Fatalf("NormalizeEmail = %q", got)
	}
}

func TestValidatePassword(t *testing.T) {
	email := "kevin.sahala@example.com"
	valid := "correct horse battery staple"
	if err := ValidatePassword(valid, email); err != nil {
		t.Fatalf("expected passphrase to be valid: %v", err)
	}
	weak := map[string]string{
		"too short":            "short1",
		"common password":      "Password1234",
		"equals email":         email,
		"equals email local":   "kevin.sahala",
		"control character":    "abcdefghijkl\n",
		"single repeated rune": "aaaaaaaaaaaa",
		"empty":                "",
	}
	for name, password := range weak {
		if err := ValidatePassword(password, email); err == nil {
			t.Errorf("%s: expected password to be rejected", name)
		}
	}
	long := make([]byte, 129)
	for i := range long {
		long[i] = 'a'
	}
	if err := ValidatePassword(string(long), email); err == nil {
		t.Error("expected 129-character password to be rejected")
	}
}
