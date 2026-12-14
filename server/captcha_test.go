package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testCaptchaSecret = "test-secret"
	testCaptchaHost   = "auth.test"
)

// captchaPass is a successful siteverify answer for action on the test host.
func captchaPass(action string) string {
	return `{"success":true,"hostname":"` + testCaptchaHost + `","action":"` + action + `"}`
}

func captchaActionFor(path string) string {
	if path == "/reset-token" {
		return captchaActionPasswordReset
	}
	return captchaActionSignup
}

// fakeTurnstile stands in for Cloudflare's siteverify endpoint.
type fakeTurnstile struct {
	mu       sync.Mutex
	calls    int
	lastForm map[string]string
	// reply is the JSON body; status overrides 200 when non-zero.
	reply  string
	status int
}

func (f *fakeTurnstile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastForm = map[string]string{"secret": r.FormValue("secret"), "response": r.FormValue("response"), "remoteip": r.FormValue("remoteip")}
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	_, _ = w.Write([]byte(f.reply))
}

func (f *fakeTurnstile) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newCaptchaServer(t *testing.T, fake *fakeTurnstile, mutate func(*Config)) *Server {
	cf := httptest.NewServer(fake)
	t.Cleanup(cf.Close)
	httpServer, s := newTestServer(t, func(c *Config) {
		c.EnableSignup = true
		c.Web.Dir = "../o2web"
		c.Captcha = CaptchaConfig{SiteKey: "test-site-key", SecretKey: testCaptchaSecret, VerifyURL: cf.URL, Hostnames: []string{testCaptchaHost}}
		if mutate != nil {
			mutate(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return s
}

func decodeErr(t *testing.T, rr *httptest.ResponseRecorder) signupErrorResponse {
	t.Helper()
	var resp signupErrorResponse
	require.NoError(t, json.NewDecoder(rr.Body).Decode(&resp))
	return resp
}

func TestCaptchaGuardsCodeEndpoints(t *testing.T) {
	for _, path := range []string{"/signup-token", "/reset-token"} {
		action := captchaActionFor(path)
		t.Run(path, func(t *testing.T) {
			t.Run("missing token is rejected without calling Cloudflare", func(t *testing.T) {
				fake := &fakeTurnstile{reply: `{"success":true}`}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com"}, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				require.Equal(t, captchaFailedError, decodeErr(t, rr).Error)
				require.Zero(t, fake.Calls())
			})
			t.Run("rejected token", func(t *testing.T) {
				fake := &fakeTurnstile{reply: `{"success":false,"error-codes":["invalid-input-response"]}`}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "bad"}, "203.0.113.5:1000")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				require.Equal(t, captchaFailedError, decodeErr(t, rr).Error)
			})
			t.Run("accepted token passes the secret, token and client ip", func(t *testing.T) {
				fake := &fakeTurnstile{reply: captchaPass(action)}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "203.0.113.5:1000")
				require.NotContains(t, rr.Body.String(), "captcha_")
				require.NotEqual(t, http.StatusTooManyRequests, rr.Code)
				require.Equal(t, map[string]string{"secret": testCaptchaSecret, "response": "good", "remoteip": "203.0.113.5"}, fake.lastForm)
			})
			t.Run("token solved for another action is rejected", func(t *testing.T) {
				other := captchaActionSignup
				if action == captchaActionSignup {
					other = captchaActionPasswordReset
				}
				fake := &fakeTurnstile{reply: captchaPass(other)}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				require.Equal(t, captchaFailedError, decodeErr(t, rr).Error)
			})
			t.Run("token solved on another host is rejected", func(t *testing.T) {
				fake := &fakeTurnstile{reply: `{"success":true,"hostname":"evil.example","action":"` + action + `"}`}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
			})
			t.Run("Cloudflare test keys skip the hostname and action checks", func(t *testing.T) {
				fake := &fakeTurnstile{reply: `{"success":true,"hostname":"example.com","metadata":{"result_with_testing_key":true}}`}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.NotContains(t, rr.Body.String(), "captcha_")
			})
			t.Run("a token is accepted once even if Cloudflare would pass it again", func(t *testing.T) {
				fake := &fakeTurnstile{reply: captchaPass(action)}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "once"}, "")
				require.NotContains(t, rr.Body.String(), "captcha_")
				rr = postJSON(s, path, signupTokenRequest{Email: "john@acme.com", CaptchaToken: "once"}, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				require.Equal(t, captchaFailedError, decodeErr(t, rr).Error)
				require.Equal(t, 1, fake.Calls())
			})
			t.Run("redirect from siteverify is not followed", func(t *testing.T) {
				fake := &fakeTurnstile{status: http.StatusFound}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.Equal(t, http.StatusServiceUnavailable, rr.Code)
			})
			t.Run("Cloudflare down blocks by default", func(t *testing.T) {
				fake := &fakeTurnstile{status: http.StatusBadGateway}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.Equal(t, http.StatusServiceUnavailable, rr.Code)
				require.Equal(t, captchaUnavailableError, decodeErr(t, rr).Error)
			})
			t.Run("Cloudflare internal error blocks by default", func(t *testing.T) {
				fake := &fakeTurnstile{reply: `{"success":false,"error-codes":["internal-error"]}`}
				s := newCaptchaServer(t, fake, nil)
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.Equal(t, http.StatusServiceUnavailable, rr.Code)
			})
			t.Run("Cloudflare down with failOpen lets the request through", func(t *testing.T) {
				fake := &fakeTurnstile{status: http.StatusBadGateway}
				s := newCaptchaServer(t, fake, func(c *Config) { c.Captcha.FailOpen = true })
				rr := postJSON(s, path, signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "good"}, "")
				require.NotContains(t, rr.Body.String(), "captcha_")
				require.Equal(t, 1, fake.Calls())
			})
		})
	}
}

func TestCaptchaOffAcceptsRequestsWithoutToken(t *testing.T) {
	s, _ := newSignupFlowServer(t)
	rr := postJSON(s, "/signup-token", signupTokenRequest{Email: "jane@acme.com"}, "")
	require.NotContains(t, rr.Body.String(), "captcha_")
}

// Failed captchas must not use up the per-email budget, or bots could lock a real user out.
func TestFailedCaptchaDoesNotSpendEmailBudget(t *testing.T) {
	fake := &fakeTurnstile{reply: `{"success":false}`}
	s := newCaptchaServer(t, fake, nil)
	for i := 0; i < codeSendPerEmail*2; i++ {
		rr := postJSON(s, "/signup-token", signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "bot" + strconv.Itoa(i)}, "198.51.100."+strconv.Itoa(1+i)+":1000")
		require.Equal(t, http.StatusBadRequest, rr.Code)
	}
	fake.mu.Lock()
	fake.reply = captchaPass(captchaActionSignup)
	fake.mu.Unlock()
	rr := postJSON(s, "/signup-token", signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "human"}, "203.0.113.7:1000")
	require.NotEqual(t, http.StatusTooManyRequests, rr.Code)
	require.NotContains(t, rr.Body.String(), "captcha_")
}

// The IP limit runs first so a flood from one address never reaches Cloudflare.
func TestIPLimitRunsBeforeCaptcha(t *testing.T) {
	fake := &fakeTurnstile{reply: `{"success":false}`}
	s := newCaptchaServer(t, fake, func(c *Config) { c.AuthRateLimits = AuthRateLimits{CodeSendPerIP: 3} })
	for i := 0; i < 3; i++ {
		postJSON(s, "/reset-token", signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "bot" + strconv.Itoa(i)}, "203.0.113.8:1000")
	}
	rr := postJSON(s, "/reset-token", signupTokenRequest{Email: "jane@acme.com", CaptchaToken: "bot-last"}, "203.0.113.8:1000")
	require.Equal(t, http.StatusTooManyRequests, rr.Code)
	require.Equal(t, 3, fake.Calls())
}

func TestAuthRateLimitsOverrideSubmitPerIP(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.EnableSignup = true
		c.Web.Dir = "../o2web"
		c.AuthRateLimits = AuthRateLimits{SubmitPerIP: 2}
	})
	t.Cleanup(httpServer.Close)
	for i := 0; i < 2; i++ {
		rr := postForm(s, "/password_reset", signupForm("user"+string(rune('a'+i))+"@acme.com", "000000"), "203.0.113.9:1000")
		require.NotEqual(t, http.StatusTooManyRequests, rr.Code)
	}
	rr := postForm(s, "/signup", signupForm("other@acme.com", "000000"), "203.0.113.9:1000")
	require.Equal(t, http.StatusTooManyRequests, rr.Code, "sign-up and reset share the per-IP budget")
}

func TestCaptchaWidgetRendering(t *testing.T) {
	fake := &fakeTurnstile{reply: `{"success":true}`}
	s := newCaptchaServer(t, fake, nil)
	for path, action := range map[string]string{"/signup": "signup", "/password_reset": "password-reset"} {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, rr.Code)
		body := rr.Body.String()
		require.Contains(t, body, `data-sitekey="test-site-key" data-action="`+action+`"`)
		require.Contains(t, body, "static/captcha.js")
		require.NotContains(t, body, testCaptchaSecret)
	}

	off, _ := newSignupFlowServer(t)
	rr := httptest.NewRecorder()
	off.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/signup", nil))
	require.False(t, strings.Contains(rr.Body.String(), `id="captcha"`))
}

func TestCaptchaHostnamesDefaultToIssuerHost(t *testing.T) {
	v := newCaptchaVerifier(CaptchaConfig{SiteKey: "k"}, "auth.example.com", time.Now)
	require.Equal(t, []string{"auth.example.com"}, v.hostnames)
	v = newCaptchaVerifier(CaptchaConfig{SiteKey: "k", Hostnames: []string{"a.example", "b.example"}}, "auth.example.com", time.Now)
	require.Equal(t, []string{"a.example", "b.example"}, v.hostnames)
	require.Nil(t, newCaptchaVerifier(CaptchaConfig{}, "auth.example.com", time.Now), "off without a site key")
}

func TestValidateCaptchaVerifyURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"":                                 true,
		DefaultTurnstileVerifyURL:          true,
		"http://127.0.0.1:8080/siteverify": true,
		"http://localhost/siteverify":      true,
		"http://[::1]:9000/":               true,
		"http://10.0.0.5/siteverify":       false,
		"http://metadata.internal/":        false,
		"ftp://example.com/":               false,
		"/relative":                        false,
		"https://":                         false,
	} {
		err := ValidateCaptchaVerifyURL(raw)
		if ok {
			require.NoError(t, err, raw)
		} else {
			require.Error(t, err, raw)
		}
	}
}
