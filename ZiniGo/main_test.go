package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApplyConfigFileRespectsCLIFlags(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"username": "placeholder-user",
		"password": "placeholder-pass",
		"fingerprint": "file-fp",
		"newsstand_id": 202,
		"cookies": "zwrt=filetoken",
		"user_id": "file-uid",
		"output_dir": "/from/config/magazines"
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := AppConfig{
		Username:    "cli-user",
		Password:    "cli-pass",
		Fingerprint: "abcd123",
		NewsstandID: 101,
	}
	explicit := map[string]bool{
		"u": true,
		"p": true,
	}

	if err := applyConfigFile(cfgPath, &cfg, explicit); err != nil {
		t.Fatalf("applyConfigFile returned error: %v", err)
	}

	if cfg.Username != "cli-user" {
		t.Errorf("expected CLI username to win, got %q", cfg.Username)
	}
	if cfg.Password != "cli-pass" {
		t.Errorf("expected CLI password to win, got %q", cfg.Password)
	}
	if cfg.Fingerprint != "file-fp" {
		t.Errorf("expected fingerprint from config, got %q", cfg.Fingerprint)
	}
	if cfg.NewsstandID != 202 {
		t.Errorf("expected newsstand_id 202 from config, got %d", cfg.NewsstandID)
	}
	if cfg.Cookies != "zwrt=filetoken" {
		t.Errorf("expected cookies from config, got %q", cfg.Cookies)
	}
	if cfg.UserID != "file-uid" {
		t.Errorf("expected user_id from config, got %q", cfg.UserID)
	}
	if cfg.OutputDir != "/from/config/magazines" {
		t.Errorf("expected output_dir from config, got %q", cfg.OutputDir)
	}

	// Verify explicit -o or -output overrides config.json
	for _, flagName := range []string{"o", "output"} {
		cliCfg := AppConfig{OutputDir: "/cli/override"}
		if err := applyConfigFile(cfgPath, &cliCfg, map[string]bool{flagName: true}); err != nil {
			t.Fatalf("applyConfigFile (%s) returned error: %v", flagName, err)
		}
		if cliCfg.OutputDir != "/cli/override" {
			t.Errorf("expected -%s flag to win over config, got %q", flagName, cliCfg.OutputDir)
		}
	}
}

func TestResolveOutputDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	base := "/work/ZiniGo"

	cases := []struct {
		name       string
		configured string
		want       string
	}{
		{name: "default empty", configured: "", want: filepath.Join(base, "issue")},
		{name: "whitespace empty", configured: "   ", want: filepath.Join(base, "issue")},
		{name: "relative path", configured: "downloads/mags", want: filepath.Join(base, "downloads", "mags")},
		{name: "absolute path", configured: "/mnt/nas/magazines/", want: "/mnt/nas/magazines"},
		{name: "tilde home", configured: "~", want: filepath.Clean(home)},
		{name: "tilde subdir", configured: "~/Magazines/Zinio", want: filepath.Join(home, "Magazines", "Zinio")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveOutputDir(base, tc.configured)
			if err != nil {
				t.Fatalf("resolveOutputDir(%q) error: %v", tc.configured, err)
			}
			if got != tc.want {
				t.Errorf("resolveOutputDir(%q) = %q, want %q", tc.configured, got, tc.want)
			}
		})
	}
}

func TestParseAndSeedCookies(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}

	raw := "Cookie: aws-waf-token=abc123; zwrt=hdr.pay.sig; zwrrt=refresh.tok.val"
	cookies, err := seedCookies(jar, zinioBase, raw)
	if err != nil {
		t.Fatalf("seedCookies error: %v", err)
	}
	if len(cookies) != 3 {
		t.Fatalf("expected 3 cookies, got %d", len(cookies))
	}

	u, _ := url.Parse(zinioBase)
	stored := jar.Cookies(u)
	if len(stored) != 3 {
		t.Fatalf("expected 3 cookies in jar, got %d", len(stored))
	}
}

func TestExtractUserIDFromCookies(t *testing.T) {
	makeJWT := func(payloadJSON string) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
		p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
		return h + "." + p + ".sig"
	}

	cases := []struct {
		name    string
		cookies []*http.Cookie
		want    string
	}{
		{
			name: "braze ab.storage.userId cookie",
			cookies: []*http.Cookie{{
				Name:  "ab.storage.userId.00000000-0000-0000-0000-000000000000",
				Value: "g%3A1234567890123456789%7Ce%3A1832179985000%7Cc%3A1797619985000",
			}},
			want: "1234567890123456789",
		},
		{
			name:    "user_id_string in zwrt",
			cookies: []*http.Cookie{{Name: "zwrt", Value: makeJWT(`{"user_id_string":"u-12345"}`)}},
			want:    "u-12345",
		},
		{
			name:    "numeric user_id in zwrt",
			cookies: []*http.Cookie{{Name: "zwrt", Value: makeJWT(`{"user_id":987654}`)}},
			want:    "987654",
		},
		{
			name:    "sub fallback in zwrrt",
			cookies: []*http.Cookie{{Name: "zwrrt", Value: makeJWT(`{"sub":"sub-42"}`)}},
			want:    "sub-42",
		},
		{
			name:    "unrelated cookie ignored",
			cookies: []*http.Cookie{{Name: "aws-waf-token", Value: makeJWT(`{"user_id":"nope"}`)}},
			want:    "",
		},
		{
			name:    "malformed jwt ignored",
			cookies: []*http.Cookie{{Name: "zwrt", Value: "not-a-jwt"}},
			want:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractUserIDFromCookies(tc.cookies); got != tc.want {
				t.Errorf("extractUserIDFromCookies() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatHTTPError(t *testing.T) {
	wafResp := &http.Response{
		StatusCode: http.StatusAccepted,
		Header:     http.Header{"X-Amzn-Waf-Action": {"challenge"}},
	}
	err := formatHTTPError("login", wafResp, nil)
	if !errors.Is(err, errWAFBlocked) {
		t.Fatalf("expected errWAFBlocked, got %v", err)
	}
	if !strings.Contains(err.Error(), "x-amzn-waf-action=challenge") {
		t.Errorf("expected waf action in error, got %q", err.Error())
	}

	plainResp := &http.Response{
		StatusCode: http.StatusUnprocessableEntity,
		Header:     http.Header{},
	}
	plainErr := formatHTTPError("library", plainResp, []byte(`{"status":false,"error":{"message":"Invalid request","internal_code":"APPERR1111"}}`))
	if errors.Is(plainErr, errWAFBlocked) {
		t.Fatalf("did not expect errWAFBlocked for 422, got %v", plainErr)
	}
	if plainErr.Error() != "library returned HTTP 422 (APPERR1111: Invalid request)" {
		t.Errorf("unexpected error message: %q", plainErr.Error())
	}
}

func TestReloginRefreshesViaEndpointAndSkipsPasswordInSessionMode(t *testing.T) {
	makeJWTWithExp := func(exp time.Time) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
		p := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
		return h + "." + p + ".sig"
	}

	freshZWRT := makeJWTWithExp(time.Now().Add(2 * time.Hour))
	refreshCalled := 0
	readerCalls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/refresh_token":
			refreshCalled++
			if r.Method != "POST" {
				t.Errorf("expected POST /api/refresh_token, got %s", r.Method)
			}
			http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: freshZWRT, Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":true}`))
		case "/api/reader/content":
			readerCalls++
			c, err := r.Cookie("zwrt")
			if err != nil || c.Value != freshZWRT {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"status":false,"error":{"message":"Invalid token","internal_code":"APPERR5555"}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"issue":{"hash":"abc"},"pages":[{"index":"1","src":"https://example.com/1.pdf"}]}}`))
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	zc := newZinioClient("zinio user name", "zinio password", "fp123", 101)
	zc.baseURL = srv.URL
	zc.userID = "123456"
	zc.sessionMode = true

	// Seed an almost-expired zwrt (2 minutes left) so ensureFreshSession triggers proactively.
	expiringZWRT := makeJWTWithExp(time.Now().Add(2 * time.Minute))
	_ = seedCookieSlice(zc.http.Jar, srv.URL, []*http.Cookie{
		{Name: "zwrt", Value: expiringZWRT},
		{Name: "zwrrt", Value: "refresh-tok"},
	})

	content, err := zc.fetchReaderContent(42)
	if err != nil {
		t.Fatalf("fetchReaderContent failed: %v", err)
	}
	if refreshCalled != 1 {
		t.Errorf("expected 1 proactive /api/refresh_token call, got %d", refreshCalled)
	}
	if readerCalls != 1 {
		t.Errorf("expected 1 /api/reader/content call after proactive refresh, got %d", readerCalls)
	}
	if len(content.Data.Pages) != 1 {
		t.Errorf("expected 1 page, got %d", len(content.Data.Pages))
	}
}

func TestReloginWithoutCredentialsOrRefreshFailsCleanly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amzn-Waf-Action", "challenge")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	zc := newZinioClient("", "", "fp", 101)
	zc.baseURL = srv.URL
	zc.sessionMode = true
	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrrt", Value: makeTestJWT(time.Now().Add(24 * time.Hour)), Path: "/api/refresh_token"},
	})
	if zc.relogin() {
		t.Fatal("expected relogin to return false when refresh_token is blocked and sessionMode is true")
	}
}
