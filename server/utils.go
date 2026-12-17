package server

import (
	"crypto/rand"
	"embed"
	"fmt"
	htmltemplate "html/template"
	"io"
	"math/big"
	texttemplate "text/template"

	"github.com/wneessen/go-mail"
)

var stdNums = []byte("0123456789")

// codeRandReader is swappable only so tests can prove codes come from it.
var codeRandReader io.Reader = rand.Reader

// getRandomCode returns length uniformly random digits; it backs sign-up OTPs, csrf values and reset codes.
func getRandomCode(length int) string {
	result := make([]byte, length)
	n := big.NewInt(int64(len(stdNums)))
	for i := range result {
		// rand.Int rejects out-of-range samples, so digits carry no modulo bias.
		d, err := rand.Int(codeRandReader, n)
		if err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		result[i] = stdNums[d.Int64()]
	}
	return string(result)
}

//go:embed email/code.html email/code.txt email/logo-light.png email/logo-dark.png
var emailFS embed.FS

var (
	codeEmailHTML = htmltemplate.Must(htmltemplate.ParseFS(emailFS, "email/code.html"))
	codeEmailText = texttemplate.Must(texttemplate.ParseFS(emailFS, "email/code.txt"))
)

type codeEmailKind int

const (
	signupCodeEmail codeEmailKind = iota
	resetCodeEmail
)

type codeEmailData struct {
	Subject, Label, Heading, Intro, Code, Site string
	Minutes                                    int
}

// newCodeEmail puts the code first in the subject and adds a plain-text part, so mail apps can offer to copy or autofill it.
func newCodeEmail(kind codeEmailKind, code string, minutes int, site string) codeEmailData {
	d := codeEmailData{Code: code, Minutes: minutes, Site: site, Label: "verification code", Heading: "Verify your email", Intro: "Enter this code to finish creating your OpenObserve account."}
	if kind == resetCodeEmail {
		d.Label, d.Heading, d.Intro = "password reset code", "Reset your password", "Enter this code to reset your OpenObserve password."
	}
	d.Subject = fmt.Sprintf("%s is your OpenObserve %s", code, d.Label)
	return d
}

func buildCodeEmail(from, to string, d codeEmailData) (*mail.Msg, error) {
	m := mail.NewMsg()
	if err := m.From(from); err != nil {
		return nil, err
	}
	if err := m.To(to); err != nil {
		return nil, err
	}
	m.Subject(d.Subject)
	if err := m.SetBodyTextTemplate(codeEmailText, d); err != nil {
		return nil, err
	}
	if err := m.AddAlternativeHTMLTemplate(codeEmailHTML, d); err != nil {
		return nil, err
	}
	// Both logos travel inside the message: mail apps block SVG and cannot reach a private issuer URL.
	for _, name := range []string{"logo-light.png", "logo-dark.png"} {
		f, err := emailFS.Open("email/" + name)
		if err != nil {
			return nil, err
		}
		err = m.EmbedReader(name, f, mail.WithFileContentID("<"+name+">"))
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return m, nil
}

func sendCodeEmail(s *Server, to string, kind codeEmailKind, code string, minutes int) error {
	m, err := buildCodeEmail(s.SmtpSender, to, newCodeEmail(kind, code, minutes, s.issuerURL.Host))
	if err != nil {
		return err
	}

	var port mail.Option
	if s.SmtpPort != 0 {
		port = mail.WithPort(s.SmtpPort)
	} else {
		port = mail.WithPort(25)
	}
	c, err := mail.NewClient(s.SmtpHost,
		mail.WithSMTPAuth(mail.SMTPAuthPlain),
		port,
		mail.WithUsername(s.SmtpUser), mail.WithPassword(s.SmtpPassword))
	if err != nil {
		return err
	}
	return c.DialAndSend(m)
}
