package server

// captcha.go checks Cloudflare Turnstile tokens on the endpoints that send
// verification emails (/signup-token and /reset-token), so bots cannot use
// them to send mail to arbitrary addresses.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// DefaultTurnstileVerifyURL is Cloudflare's server-side token check.
const DefaultTurnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

const (
	// maxCaptchaTokenLen is Turnstile's documented token size limit.
	maxCaptchaTokenLen = 2048
	captchaTimeout     = 5 * time.Second

	captchaFailedError        = "captcha_failed"
	captchaFailedMessage      = "We couldn't verify you're human. Try again."
	captchaUnavailableError   = "captcha_unavailable"
	captchaUnavailableMessage = "We couldn't verify you're human right now. Try again in a minute."
)

// CaptchaConfig enables Cloudflare Turnstile on sign-up and password reset; an empty SiteKey turns it off (fork).
type CaptchaConfig struct {
	SiteKey   string
	SecretKey string
	// VerifyURL defaults to DefaultTurnstileVerifyURL; tests point it at a fake server.
	VerifyURL string
	// FailOpen lets requests through when Cloudflare cannot be reached; the default blocks them.
	FailOpen bool
}

// captchaVerifier checks Turnstile tokens; a nil verifier means the captcha is off.
type captchaVerifier struct {
	secret    string
	verifyURL string
	failOpen  bool
	client    *http.Client
}

func newCaptchaVerifier(c CaptchaConfig) *captchaVerifier {
	if c.SiteKey == "" {
		return nil
	}
	verifyURL := c.VerifyURL
	if verifyURL == "" {
		verifyURL = DefaultTurnstileVerifyURL
	}
	return &captchaVerifier{
		secret:    c.SecretKey,
		verifyURL: verifyURL,
		failOpen:  c.FailOpen,
		client:    &http.Client{Timeout: captchaTimeout},
	}
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
}

// verify reports whether Cloudflare accepted token. A non-nil error means Cloudflare could not be asked.
func (v *captchaVerifier) verify(ctx context.Context, token, remoteIP string) (bool, []string, error) {
	form := url.Values{"secret": {v.secret}, "response": {token}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil, fmt.Errorf("siteverify returned status %d", resp.StatusCode)
	}
	var out turnstileResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return false, nil, fmt.Errorf("decode siteverify response: %w", err)
	}
	// Cloudflare reports its own failures as error codes on an unsuccessful response.
	if !out.Success && slices.Contains(out.ErrorCodes, "internal-error") {
		return false, out.ErrorCodes, errors.New("siteverify internal error")
	}
	return out.Success, out.ErrorCodes, nil
}

// checkCaptcha returns an error type, message and status when the request must be refused; an empty error type lets it through.
func (s *Server) checkCaptcha(r *http.Request, token, flow string) (string, string, int) {
	if s.captcha == nil {
		return "", "", 0
	}
	ctx := r.Context()
	ip := clientIP(r)
	if token == "" || len(token) > maxCaptchaTokenLen {
		s.logger.WarnContext(ctx, "captcha token missing or oversized", "flow", flow, "client_ip", ip)
		return captchaFailedError, captchaFailedMessage, http.StatusBadRequest
	}
	ok, codes, err := s.captcha.verify(ctx, token, ip)
	if err != nil {
		if s.captcha.failOpen {
			s.logger.ErrorContext(ctx, "captcha verification unavailable, letting request through", "flow", flow, "client_ip", ip, "err", err)
			return "", "", 0
		}
		s.logger.ErrorContext(ctx, "captcha verification unavailable", "flow", flow, "client_ip", ip, "err", err)
		return captchaUnavailableError, captchaUnavailableMessage, http.StatusServiceUnavailable
	}
	if !ok {
		s.logger.WarnContext(ctx, "captcha rejected", "flow", flow, "client_ip", ip, "error_codes", codes)
		return captchaFailedError, captchaFailedMessage, http.StatusBadRequest
	}
	return "", "", 0
}
