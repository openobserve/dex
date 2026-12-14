package server

import (
	"bytes"
	"strings"
	"testing"
)

func TestCodeEmailPutsCodeInSubjectAndCarriesBothLogos(t *testing.T) {
	for _, tc := range []struct {
		kind    codeEmailKind
		subject string
	}{
		{signupCodeEmail, "482913 is your OpenObserve verification code"},
		{resetCodeEmail, "482913 is your OpenObserve password reset code"},
	} {
		m, err := buildCodeEmail("sender@example.com", "user@example.com", newCodeEmail(tc.kind, "482913", 5, "auth.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := m.WriteTo(&buf); err != nil {
			t.Fatal(err)
		}
		raw := buf.String()
		for _, want := range []string{
			"Subject: " + tc.subject,
			"Content-Type: text/plain",
			"Content-Type: text/html",
			"Content-Id: <logo-light.png>",
			"Content-Id: <logo-dark.png>",
			"Site: auth.example.com",
		} {
			if !strings.Contains(raw, want) {
				t.Errorf("%v: message lacks %q", tc.kind, want)
			}
		}
		var html strings.Builder
		if err := codeEmailHTML.Execute(&html, newCodeEmail(tc.kind, "482913", 5, "auth.example.com")); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html.String(), ">auth.example.com</td>") {
			t.Errorf("%v: HTML lacks the Site row", tc.kind)
		}
	}
}
