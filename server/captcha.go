package server

// captcha.go checks Cloudflare Turnstile tokens on the endpoints that send
// verification emails (/signup-token and /reset-token), so bots cannot use
// them to send mail to arbitrary addresses.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	// captchaTokenTTL is how long Turnstile tokens stay valid; a replayed token is refused for that long.
	captchaTokenTTL = 5 * time.Minute

	// The Turnstile actions the pages render (data-action); siteverify must echo the one the endpoint expects.
	captchaActionSignup        = "signup"
	captchaActionPasswordReset = "password-reset"

	captchaFailedError        = "captcha_failed"
	captchaFailedMessage      = "We couldn't verify you're human. Try again."
	captchaUnavailableError   = "captcha_unavailable"
	captchaUnavailableMessage = "We couldn't verify you're human right now. Try again in a minute."
)

// CaptchaConfig enables Cloudflare Turnstile on sign-up and password reset; an empty SiteKey turns it off (fork).
type CaptchaConfig struct {
	SiteKey   string
	SecretKey string
	// VerifyURL defaults to DefaultTurnstileVerifyURL; see ValidateCaptchaVerifyURL for what is allowed.
	VerifyURL string
	// Hostnames lists the hosts a token may be solved on; empty means the issuer's host.
	Hostnames []string
	// FailOpen lets requests through when Cloudflare cannot be reached; the default blocks them.
	FailOpen bool
}

// captchaVerifier checks Turnstile tokens; a nil verifier means the captcha is off.
type captchaVerifier struct {
	secret    string
	verifyURL string
	hostnames []string
	failOpen  bool
	client    *http.Client
	// seen holds hashes of tokens already presented. Cloudflare's duplicate check is eventually
	// consistent, so a burst of parallel requests could otherwise reuse one token. Per replica,
	// like the rate limits.
	seen *rateLimiter
}

func newCaptchaVerifier(c CaptchaConfig, issuerHost string, now func() time.Time) *captchaVerifier {
	if c.SiteKey == "" {
		return nil
	}
	verifyURL := c.VerifyURL
	if verifyURL == "" {
		verifyURL = DefaultTurnstileVerifyURL
	}
	hostnames := c.Hostnames
	if len(hostnames) == 0 && issuerHost != "" {
		hostnames = []string{issuerHost}
	}
	return &captchaVerifier{
		secret:    c.SecretKey,
		verifyURL: verifyURL,
		hostnames: hostnames,
		failOpen:  c.FailOpen,
		client: &http.Client{
			Timeout: captchaTimeout,
			// A redirect is never a valid siteverify answer, and following one could send the secret elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		seen: newRateLimiter(now, 1, captchaTokenTTL),
	}
}

// ValidateCaptchaVerifyURL allows HTTPS URLs, and plain HTTP only to loopback for local fakes.
func ValidateCaptchaVerifyURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("captcha.verifyURL %q is not an absolute URL", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("captcha.verifyURL %q must use https (plain http is allowed only for localhost)", raw)
	default:
		return fmt.Errorf("captcha.verifyURL %q must use https", raw)
	}
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
	Metadata   struct {
		// ResultWithTestingKey marks answers for Cloudflare's test secrets, which carry no action and hostname "example.com".
		ResultWithTestingKey bool `json:"result_with_testing_key"`
	} `json:"metadata"`
}

// verify reports whether Cloudflare accepted token for action on an allowed host; reason says why not.
// A non-nil error means Cloudflare could not be asked.
func (v *captchaVerifier) verify(ctx context.Context, token, remoteIP, action string) (bool, string, []string, error) {
	form := url.Values{"secret": {v.secret}, "response": {token}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.client.Do(req)
	if err != nil {
		return false, "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, "", nil, fmt.Errorf("siteverify returned status %d", resp.StatusCode)
	}
	var out turnstileResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return false, "", nil, fmt.Errorf("decode siteverify response: %w", err)
	}
	// Cloudflare reports its own failures as error codes on an unsuccessful response.
	if !out.Success && slices.Contains(out.ErrorCodes, "internal-error") {
		return false, "", out.ErrorCodes, errors.New("siteverify internal error")
	}
	if !out.Success {
		return false, "rejected", out.ErrorCodes, nil
	}
	if out.Metadata.ResultWithTestingKey {
		return true, "", nil, nil
	}
	if out.Action != action {
		return false, "action_mismatch", nil, nil
	}
	if !slices.ContainsFunc(v.hostnames, func(h string) bool { return strings.EqualFold(h, out.Hostname) }) {
		return false, "hostname_mismatch", nil, nil
	}
	return true, "", nil, nil
}

// captchaTokenKey keeps the replay set small whatever the token size.
func captchaTokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// checkCaptcha returns an error type, message and status when the request must be refused; an empty error type lets it through.
func (s *Server) checkCaptcha(r *http.Request, token, action string) (string, string, int) {
	if s.captcha == nil {
		return "", "", 0
	}
	ctx := r.Context()
	ip := clientIP(r)
	if token == "" || len(token) > maxCaptchaTokenLen {
		s.logger.WarnContext(ctx, "captcha token missing or oversized", "action", action, "client_ip", ip)
		return captchaFailedError, captchaFailedMessage, http.StatusBadRequest
	}
	// Marked before asking Cloudflare, so parallel requests carrying one token cannot all pass.
	if _, fresh := s.captcha.seen.allow(captchaTokenKey(token)); !fresh {
		s.logger.WarnContext(ctx, "captcha token replayed", "action", action, "client_ip", ip)
		return captchaFailedError, captchaFailedMessage, http.StatusBadRequest
	}
	ok, reason, codes, err := s.captcha.verify(ctx, token, ip, action)
	if err != nil {
		if s.captcha.failOpen {
			s.logger.ErrorContext(ctx, "captcha verification unavailable, letting request through", "action", action, "client_ip", ip, "err", err)
			return "", "", 0
		}
		s.logger.ErrorContext(ctx, "captcha verification unavailable", "action", action, "client_ip", ip, "err", err)
		return captchaUnavailableError, captchaUnavailableMessage, http.StatusServiceUnavailable
	}
	if !ok {
		s.logger.WarnContext(ctx, "captcha rejected", "action", action, "reason", reason, "client_ip", ip, "error_codes", codes)
		return captchaFailedError, captchaFailedMessage, http.StatusBadRequest
	}
	return "", "", 0
}
