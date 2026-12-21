package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/icza/gox/stringsx"
	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"io/ioutil"
	"log"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	zinioBase      = "https://www.zinio.com"
	zinioUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

var (
	errWAFBlocked     = errors.New("blocked by AWS WAF")
	errReauthRequired = errors.New("re-authentication required")
)

// LoginResponse is the response from POST /api/x7b9q-sync
type LoginResponse struct {
	Status bool      `json:"status"`
	Data   LoginData `json:"data"`
}

type LoginData struct {
	User LoginUser `json:"user"`
}

type LoginUser struct {
	UserIDString string `json:"user_id_string"`
	Email        string `json:"email"`
}

// LibraryResponse is the paginated response from /api/newsstand/newsstands/101/users/{id}/library-issues
type LibraryResponse struct {
	Metadata LibraryMeta    `json:"metadata"`
	Data     []LibraryIssue `json:"data"`
}

type LibraryMeta struct {
	Results int `json:"results"`
	Offset  int `json:"offset"`
	Limit   int `json:"limit"`
}

type LibraryIssue struct {
	Id          int        `json:"id"`
	Name        string     `json:"name"`
	CoverDate   string     `json:"cover_date"`
	PublishDate string     `json:"publish_date"`
	Publication LibraryPub `json:"publication"`
}

type LibraryPub struct {
	Id            int    `json:"id"`
	Name          string `json:"name"`
	LegacyContent int    `json:"legacy_content"`
}

// ReaderContent is the response from /api/reader/content
type ReaderContent struct {
	Data ReaderData `json:"data"`
}

type ReaderData struct {
	Issue ReaderIssue  `json:"issue"`
	Pages []ReaderPage `json:"pages"`
}

type ReaderIssue struct {
	LegacyHash  string `json:"legacy_hash"`
	Hash        string `json:"hash"`
	Publication struct {
		LegacyContent int `json:"legacy_content"`
	} `json:"publication"`
}

type ReaderPage struct {
	Index string `json:"index"`
	Src   string `json:"src"`
}

// ZinioClient holds HTTP session state and credentials for re-authentication.
type ZinioClient struct {
	http                 *http.Client
	baseURL              string
	username             string
	password             string
	fingerprint          string
	newsstandID          int
	projectID            int
	userID               string
	sessionMode          bool   // true when authenticated via -firefox or -cookies
	useFirefox           bool   // true when -firefox / -firefox-profile is active
	firefoxProfileHint   string // optional user-specified Firefox profile
	firefoxProfilePath   string // resolved Firefox profile directory
	devices              []ZinioDevice
	activeDevice         *ZinioDevice
	cookieMeta           map[string]CachedCookie
	sessionCachePath     string
	authWait             time.Duration
	lastProactiveAttempt time.Time
}

func newZinioClient(username, password, fingerprint string, newsstandID int) *ZinioClient {
	jar, err := cookiejar.New(nil)
	if err != nil {
		log.Fatalf("failed to create cookie jar: %v", err)
	}
	return &ZinioClient{
		http: &http.Client{
			Jar:     jar,
			Timeout: 30 * time.Second,
		},
		baseURL:     zinioBase,
		username:    username,
		password:    password,
		fingerprint: fingerprint,
		newsstandID: newsstandID,
		projectID:   defaultProjectID,
		cookieMeta:  map[string]CachedCookie{},
	}
}

func (z *ZinioClient) apiBase() string {
	if z.baseURL != "" {
		return z.baseURL
	}
	return zinioBase
}

// ensureFreshSession proactively refreshes the 2-hour zwrt access token when it is
// within proactiveRefreshWindow of expiring (or already expired) so multi-hour downloads
// don't hit avoidable 401s.
func (z *ZinioClient) ensureFreshSession() {
	exp, ok := z.currentZWRTExpiry()
	if !ok {
		return
	}
	remaining := time.Until(exp)
	if remaining > proactiveRefreshWindow {
		return
	}
	if remaining > 0 {
		// Token is still valid; avoid spamming refresh on every issue if an earlier proactive try failed.
		if !z.lastProactiveAttempt.IsZero() && time.Since(z.lastProactiveAttempt) < 2*time.Minute {
			return
		}
		z.lastProactiveAttempt = time.Now()
		fmt.Printf("Access token (zwrt) expires in %s — refreshing session proactively...\n", remaining.Round(time.Second))
		z.reloginWithWait(false)
		return
	}
	fmt.Printf("Access token (zwrt) expired %s ago — refreshing session...\n", (-remaining).Round(time.Second))
	z.reloginWithWait(true)
}

// refreshFromFirefox checks whether the live Firefox profile has a fresher zwrt (or updated
// aws-waf-token / zwrrt) and merges them into the client's cookie jar without clobbering
// fresher in-memory tokens.
func (z *ZinioClient) refreshFromFirefox() bool {
	if !z.useFirefox {
		return false
	}
	hint := z.firefoxProfilePath
	if hint == "" {
		hint = z.firefoxProfileHint
	}
	ffCookies, profilePath, err := loadFirefoxZinioCookies(hint)
	if err != nil || len(ffCookies) == 0 {
		return false
	}
	if z.firefoxProfilePath == "" {
		z.firefoxProfilePath = profilePath
	}

	if z.mergeCookiesIfFresher(ffCookies) {
		if exp, ok := z.currentZWRTExpiry(); ok {
			fmt.Printf("Reloaded fresher session from Firefox (zwrt valid for %s)\n", time.Until(exp).Round(time.Minute))
		}
		z.saveSessionCache()
		return true
	}
	return false
}

func isPlaceholderCredentials(username, password string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	p := strings.ToLower(strings.TrimSpace(password))
	return u == "" || p == "" || u == "zinio user name" || p == "zinio password"
}

func (z *ZinioClient) relogin() bool {
	return z.reloginWithWait(true)
}

func (z *ZinioClient) reloginWithWait(allowWait bool) bool {
	// Tier 1: If using Firefox, check whether Firefox already has a fresher zwrt cookie.
	if z.refreshFromFirefox() {
		return true
	}

	// Tier 2: Renew the 2-hour zwrt access token via Zinio's /api/refresh_token using zwrrt.
	for attempt := 0; attempt < 2; attempt++ {
		fmt.Printf("Refreshing Zinio access token via /api/refresh_token (attempt %d/2)...\n", attempt+1)
		err := z.refreshAccessToken()
		if err == nil {
			if exp, ok := z.currentZWRTExpiry(); ok {
				fmt.Printf("Access token refreshed (valid for %s)\n", time.Until(exp).Round(time.Minute))
			} else {
				fmt.Println("Access token refreshed")
			}
			return true
		}
		fmt.Printf("Token refresh failed: %v\n", err)
		if errors.Is(err, errWAFBlocked) || errors.Is(err, errNoRefreshToken) {
			break
		}
		if attempt == 0 {
			time.Sleep(5 * time.Second)
		}
	}

	// Tier 3: In Firefox mode, optionally wait for the user to reload zinio.com in Firefox
	// rather than immediately aborting a long download run.
	if allowWait && z.waitForFirefoxRenewal() {
		return true
	}

	// Tier 4: Never fall back to password login in browser-session mode or with sample placeholders.
	if z.sessionMode || isPlaceholderCredentials(z.username, z.password) {
		if allowWait {
			fmt.Println("Session could not be refreshed automatically; please visit zinio.com in Firefox to renew your session and re-run")
		}
		return false
	}

	delays := []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}
	for attempt, delay := range delays {
		fmt.Printf("Re-authenticating with credentials (attempt %d/%d)...\n", attempt+1, len(delays))
		resp, err := login(z.http, z.username, z.password, z.fingerprint, z.newsstandID)
		if err == nil && resp.Status && resp.Data.User.UserIDString != "" {
			z.userID = resp.Data.User.UserIDString
			fmt.Println("Re-authenticated as:", resp.Data.User.Email)
			return true
		}
		if errors.Is(err, errWAFBlocked) {
			fmt.Printf("Re-login blocked: %v\n", err)
			return false
		}
		reason := "server returned status=false or empty user_id"
		if err != nil {
			reason = err.Error()
		}
		fmt.Printf("Re-login failed: %s — waiting %s before retry\n", reason, delay)
		time.Sleep(delay)
	}
	fmt.Println("Re-authentication failed after all attempts")
	return false
}

type AppConfig struct {
	Username       string
	Password       string
	Fingerprint    string
	NewsstandID    int
	ProjectID      int
	Cookies        string
	UserID         string
	UseFirefox     bool
	FirefoxProfile string
	OutputDir      string
	AuthWait       time.Duration
}

func applyConfigFile(configPath string, cfg *AppConfig, explicitFlags map[string]bool) error {
	if !fileExists(configPath) {
		return nil
	}
	fmt.Println("Config file loaded")
	byteValue, readErr := ioutil.ReadFile(configPath)
	if readErr != nil {
		return fmt.Errorf("failed to read %s: %w", configPath, readErr)
	}

	if !explicitFlags["u"] {
		if u := gjson.GetBytes(byteValue, "username"); u.Exists() && u.String() != "" {
			cfg.Username = u.String()
			fmt.Println("Username taken from config file")
		}
	}
	if !explicitFlags["p"] {
		if p := gjson.GetBytes(byteValue, "password"); p.Exists() && p.String() != "" {
			cfg.Password = p.String()
			fmt.Println("Password taken from config file")
		}
	}
	if !explicitFlags["ns"] {
		if ns := gjson.GetBytes(byteValue, "newsstand_id"); ns.Exists() && ns.Int() > 0 {
			cfg.NewsstandID = int(ns.Int())
			fmt.Println("Newsstand ID taken from config file")
		}
	}
	if !explicitFlags["cookies"] {
		if c := gjson.GetBytes(byteValue, "cookies"); c.Exists() && c.String() != "" {
			cfg.Cookies = c.String()
			fmt.Println("Cookies taken from config file")
		}
	}
	if !explicitFlags["userid"] {
		if uid := gjson.GetBytes(byteValue, "user_id"); uid.Exists() && uid.String() != "" {
			cfg.UserID = uid.String()
			fmt.Println("User ID taken from config file")
		}
	}
	if !explicitFlags["firefox"] {
		if ff := gjson.GetBytes(byteValue, "firefox"); ff.Exists() && ff.Bool() {
			cfg.UseFirefox = true
			fmt.Println("Firefox cookie loading enabled from config file")
		}
	}
	if !explicitFlags["firefox-profile"] {
		if ffp := gjson.GetBytes(byteValue, "firefox_profile"); ffp.Exists() && ffp.String() != "" {
			cfg.FirefoxProfile = ffp.String()
			fmt.Println("Firefox profile taken from config file")
		}
	}
	if !explicitFlags["o"] && !explicitFlags["output"] {
		if out := gjson.GetBytes(byteValue, "output_dir"); out.Exists() && strings.TrimSpace(out.String()) != "" {
			cfg.OutputDir = strings.TrimSpace(out.String())
			fmt.Println("Output directory taken from config file")
		}
	}
	if !explicitFlags["project"] {
		if pid := gjson.GetBytes(byteValue, "project_id"); pid.Exists() && pid.Int() > 0 {
			cfg.ProjectID = int(pid.Int())
		}
	}
	if !explicitFlags["auth-wait"] {
		if aw := gjson.GetBytes(byteValue, "auth_wait"); aw.Exists() && strings.TrimSpace(aw.String()) != "" {
			if d, parseErr := time.ParseDuration(strings.TrimSpace(aw.String())); parseErr == nil {
				cfg.AuthWait = d
			}
		}
	}
	if !explicitFlags["fingerprint"] {
		if fp := gjson.GetBytes(byteValue, "fingerprint"); fp.Exists() && fp.String() != "" {
			cfg.Fingerprint = fp.String()
			fmt.Println("Fingerprint taken from config file")
		} else {
			fmt.Println("No fingerprint in config, generating one")
			newJson, _ := sjson.Set(string(byteValue), "fingerprint", randSeq(15))
			if writeErr := ioutil.WriteFile(configPath, []byte(newJson), 0644); writeErr != nil {
				return fmt.Errorf("unable to write %s: %w", configPath, writeErr)
			}
			cfg.Fingerprint = gjson.Get(newJson, "fingerprint").String()
		}
	}
	return nil
}

func parseCookieHeader(raw string) ([]*http.Cookie, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "cookie:") {
		trimmed = strings.TrimSpace(trimmed[len("cookie:"):])
	}
	req := &http.Request{
		Header: http.Header{"Cookie": {trimmed}},
	}
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return nil, fmt.Errorf("no valid cookies found in cookie header")
	}
	return cookies, nil
}

func seedCookieSlice(jar http.CookieJar, baseURL string, cookies []*http.Cookie) error {
	if len(cookies) == 0 {
		return nil
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("invalid base URL %q: %w", baseURL, err)
	}
	jar.SetCookies(u, cookies)
	return nil
}

func seedCookies(jar http.CookieJar, baseURL string, raw string) ([]*http.Cookie, error) {
	cookies, err := parseCookieHeader(raw)
	if err != nil || len(cookies) == 0 {
		return cookies, err
	}
	if err := seedCookieSlice(jar, baseURL, cookies); err != nil {
		return nil, err
	}
	return cookies, nil
}

func extractUserIDFromCookies(cookies []*http.Cookie) string {
	// 1. Check Zinio's Braze userId cookie (ab.storage.userId.<uuid>), formatted as URL-encoded "g:<user_id>|e:...|..."
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, "ab.storage.userId.") {
			continue
		}
		decoded, err := url.QueryUnescape(c.Value)
		if err != nil {
			decoded = c.Value
		}
		for _, part := range strings.Split(decoded, "|") {
			if strings.HasPrefix(part, "g:") {
				if uid := strings.TrimSpace(strings.TrimPrefix(part, "g:")); uid != "" {
					return uid
				}
			}
		}
	}

	// 2. Fallback: inspect JWT payload claims in zwrt/zwrrt if not encrypted.
	for _, c := range cookies {
		if c.Name != "zwrt" && c.Name != "zwrrt" {
			continue
		}
		parts := strings.Split(c.Value, ".")
		if len(parts) != 3 {
			continue
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		for _, field := range []string{"user_id_string", "user_id", "userId", "sub", "id"} {
			val := gjson.GetBytes(payload, field)
			if val.Exists() && val.String() != "" {
				return val.String()
			}
		}
	}
	return ""
}

func formatHTTPError(op string, resp *http.Response, body []byte) error {
	if wafAction := resp.Header.Get("x-amzn-waf-action"); wafAction != "" {
		return fmt.Errorf("%s %w (HTTP %d, x-amzn-waf-action=%s) — sign in via Firefox and run with -firefox, or pass cookies with -cookies / config.json",
			op, errWAFBlocked, resp.StatusCode, wafAction)
	}
	if len(body) > 0 {
		msg := strings.TrimSpace(gjson.GetBytes(body, "error.message").String())
		code := strings.TrimSpace(gjson.GetBytes(body, "error.internal_code").String())
		if msg != "" && code != "" {
			return fmt.Errorf("%s returned HTTP %d (%s: %s)", op, resp.StatusCode, code, msg)
		}
		if msg != "" {
			return fmt.Errorf("%s returned HTTP %d (%s)", op, resp.StatusCode, msg)
		}
	}
	return fmt.Errorf("%s returned HTTP %d", op, resp.StatusCode)
}

func resolveOutputDir(baseDir, configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed == "" {
		return filepath.Join(baseDir, "issue"), nil
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand home directory in %q: %w", trimmed, err)
		}
		if trimmed == "~" {
			trimmed = home
		} else {
			trimmed = filepath.Join(home, trimmed[2:])
		}
	}
	if !filepath.IsAbs(trimmed) {
		trimmed = filepath.Join(baseDir, trimmed)
	}
	return filepath.Clean(trimmed), nil
}

func main() {
	usernamePtr := flag.String("u", "", "Zinio Username")
	passwordPtr := flag.String("p", "", "Zinio Password")
	deviceFingerprintPtr := flag.String("fingerprint", "abcd123", "Device fingerprint")
	newsstandIDPtr := flag.Int("ns", 101, "Newsstand ID")
	projectIDPtr := flag.Int("project", defaultProjectID, "Zinio project ID for device-limit API")
	cookiesPtr := flag.String("cookies", "", "Browser Cookie header from a signed-in Zinio session (e.g. 'aws-waf-token=...; zwrt=...')")
	userIDPtr := flag.String("userid", "", "Zinio user_id_string (optional when using -cookies or -firefox; auto-detected from zwrt JWT when possible)")
	firefoxPtr := flag.Bool("firefox", false, "Read Zinio session cookies from a local Firefox profile")
	firefoxProfilePtr := flag.String("firefox-profile", "", "Firefox profile name or directory path (implies -firefox)")
	authWaitPtr := flag.Duration("auth-wait", defaultAuthWaitTimeout, "How long to wait for Firefox to renew an expired session before aborting (0 to fail immediately)")
	var outputDir string
	flag.StringVar(&outputDir, "o", "", "Output directory for downloaded PDFs (defaults to ./issue)")
	flag.StringVar(&outputDir, "output", "", "Output directory for downloaded PDFs (alias for -o)")

	flag.Parse()

	explicitFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	mydir, err := os.Getwd()
	if err != nil {
		fmt.Println(err)
	}

	cfg := AppConfig{
		Username:       *usernamePtr,
		Password:       *passwordPtr,
		Fingerprint:    *deviceFingerprintPtr,
		NewsstandID:    *newsstandIDPtr,
		ProjectID:      *projectIDPtr,
		Cookies:        *cookiesPtr,
		UserID:         *userIDPtr,
		UseFirefox:     *firefoxPtr,
		FirefoxProfile: *firefoxProfilePtr,
		OutputDir:      outputDir,
		AuthWait:       *authWaitPtr,
	}

	if cfgErr := applyConfigFile(filepath.Join(mydir, "config.json"), &cfg, explicitFlags); cfgErr != nil {
		log.Fatalf("Config error: %v", cfgErr)
	}
	if cfg.FirefoxProfile != "" {
		cfg.UseFirefox = true
	}

	zc := newZinioClient(cfg.Username, cfg.Password, cfg.Fingerprint, cfg.NewsstandID)
	zc.projectID = cfg.ProjectID
	zc.useFirefox = cfg.UseFirefox
	zc.firefoxProfileHint = cfg.FirefoxProfile
	zc.authWait = cfg.AuthWait
	zc.sessionCachePath = filepath.Join(mydir, defaultSessionCacheFilename)

	var seededCookies []*http.Cookie
	var firefoxProfilePath string
	if cfg.Cookies != "" {
		var cookieErr error
		seededCookies, cookieErr = parseCookieHeader(cfg.Cookies)
		if cookieErr != nil {
			log.Fatalf("Invalid cookies: %v", cookieErr)
		}
		zc.mergeCookiesIfFresher(seededCookies)
		fmt.Printf("Loaded %d cookie(s) into session\n", len(seededCookies))
	} else if cfg.UseFirefox {
		ffCookies, profilePath, ffErr := loadFirefoxZinioCookies(cfg.FirefoxProfile)
		if ffErr != nil {
			log.Fatalf("Failed to load Firefox cookies: %v", ffErr)
		}
		zc.mergeCookiesIfFresher(ffCookies)
		seededCookies = ffCookies
		firefoxProfilePath = profilePath
		zc.firefoxProfilePath = profilePath
		fmt.Printf("Loaded %d Zinio cookie(s) from Firefox profile: %s\n", len(seededCookies), profilePath)
	}

	if cfg.UserID == "" && firefoxProfilePath != "" {
		if extracted := readFirefoxZinioUserID(firefoxProfilePath); extracted != "" {
			cfg.UserID = extracted
			fmt.Println("User ID loaded from Firefox localStorage:", cfg.UserID)
		}
	}

	if cfg.UserID == "" && len(seededCookies) > 0 {
		if extracted := extractUserIDFromCookies(seededCookies); extracted != "" {
			cfg.UserID = extracted
			fmt.Println("User ID extracted from session cookie:", cfg.UserID)
		}
	}

	if cfg.UserID != "" && len(seededCookies) > 0 {
		zc.userID = cfg.UserID
		zc.sessionMode = true
		zc.loadSessionCache()
		fmt.Println("Using browser session cookies | UserID:", zc.userID)
		zc.logSessionTokenStatus()
		if exp, ok := zc.currentZWRTExpiry(); !ok || time.Until(exp) > 0 {
			if devErr := zc.discoverRegisteredDevices(); devErr != nil {
				fmt.Printf("Note: could not discover registered devices: %v\n", devErr)
			}
		}
		zc.ensureFreshSession()
		if len(zc.devices) == 0 {
			if exp, ok := zc.currentZWRTExpiry(); !ok || time.Until(exp) > 0 {
				if devErr := zc.discoverRegisteredDevices(); devErr != nil {
					fmt.Printf("Note: could not discover registered devices: %v\n", devErr)
				}
			}
		}
	} else {
		if cfg.Username == "" || cfg.Password == "" {
			log.Fatal("Credentials required: provide -u/-p (or config.json), or pass browser session cookies with -cookies (and -userid if not embedded in zwrt)")
		}

		loginResp, loginErr := login(zc.http, zc.username, zc.password, zc.fingerprint, zc.newsstandID)
		if loginErr != nil {
			log.Fatalf("Login failed: %v", loginErr)
		}
		if !loginResp.Status || loginResp.Data.User.UserIDString == "" {
			log.Fatal("Login failed: server returned status=false")
		}
		zc.userID = loginResp.Data.User.UserIDString
		fmt.Println("Logged in as:", loginResp.Data.User.Email, "| UserID:", zc.userID)
	}

	issueDirectory, outErr := resolveOutputDir(mydir, cfg.OutputDir)
	if outErr != nil {
		log.Fatalf("invalid output directory: %v", outErr)
	}
	if info, statErr := os.Stat(issueDirectory); statErr == nil {
		if !info.IsDir() {
			log.Fatalf("output path %q exists and is not a directory", issueDirectory)
		}
	} else if os.IsNotExist(statErr) {
		if mkdirErr := os.MkdirAll(issueDirectory, 0755); mkdirErr != nil {
			log.Fatalf("unable to create output directory %q: %v", issueDirectory, mkdirErr)
		}
	} else {
		log.Fatalf("unable to access output directory %q: %v", issueDirectory, statErr)
	}
	fmt.Println("Output directory:", issueDirectory)

	offset := 0
	pageSize := 100
	for {
		library, fetchErr := zc.fetchLibrary(pageSize, offset)
		if fetchErr != nil {
			if errors.Is(fetchErr, errWAFBlocked) || errors.Is(fetchErr, errReauthRequired) {
				log.Fatalf("Library fetch aborted: %v", fetchErr)
			}
			// Transient failure — wait and retry rather than aborting the whole run
			fmt.Printf("Library fetch failed: %v — waiting 60s before retry\n", fetchErr)
			time.Sleep(60 * time.Second)
			continue
		}
		if len(library.Data) == 0 {
			break
		}
		fmt.Printf("Fetched %d issues (offset %d)\n", len(library.Data), offset)

		for _, issue := range library.Data {
			targetFilename := formatIssueFilename(issue)
			completeName := filepath.Join(issueDirectory, targetFilename)
			legacyName := filepath.Join(issueDirectory, legacyIssueFilename(issue))

			if fileExists(completeName) {
				fmt.Println("Already exists:", completeName)
				continue
			}
			if legacyName != completeName && fileExists(legacyName) {
				if renameErr := os.Rename(legacyName, completeName); renameErr != nil {
					fmt.Printf("Failed to rename %s -> %s: %v\n", legacyName, completeName, renameErr)
				} else {
					fmt.Printf("Renamed existing: %s -> %s\n", filepath.Base(legacyName), filepath.Base(completeName))
				}
				continue
			}

			fmt.Printf("Downloading: %s\n", strings.TrimSuffix(targetFilename, ".pdf"))
			content, readerErr := zc.fetchReaderContent(issue.Id)
			if readerErr != nil {
				if errors.Is(readerErr, errWAFBlocked) || errors.Is(readerErr, errReauthRequired) {
					log.Fatalf("Download aborted: %v", readerErr)
				}
				fmt.Printf("Skipping issue %d: %v\n", issue.Id, readerErr)
				continue
			}
			if len(content.Data.Pages) == 0 {
				fmt.Println("No pages found for issue", issue.Id)
				continue
			}

			legacyHash := content.Data.Issue.LegacyHash
			hash := content.Data.Issue.Hash

			issuePath := filepath.Join(issueDirectory, strconv.Itoa(issue.Id))

			// Build deduplicated password list to try: legacy_hash → hash → unencrypted
			seen := map[string]bool{}
			var uniquePasswords []string
			for _, pw := range []string{legacyHash, hash, ""} {
				if !seen[pw] {
					seen[pw] = true
					uniquePasswords = append(uniquePasswords, pw)
				}
			}

			var filenames []string
			for _, page := range content.Data.Pages {
				if page.Src == "" {
					continue
				}
				encPath := issuePath + "_" + page.Index + "_enc.pdf"
				decPath := issuePath + "_" + page.Index + ".pdf"

				resp, dlErr := zc.http.Get(page.Src)
				if dlErr != nil {
					fmt.Printf("Failed to download page %s: %s\n", page.Index, dlErr)
					continue
				}
				if resp.StatusCode != http.StatusOK {
					resp.Body.Close()
					fmt.Printf("Non-200 response for page %s: %d\n", page.Index, resp.StatusCode)
					continue
				}
				data, readErr := ioutil.ReadAll(resp.Body)
				resp.Body.Close()
				if readErr != nil {
					fmt.Printf("Failed to read page %s: %s\n", page.Index, readErr)
					continue
				}
				ioutil.WriteFile(encPath, data, 0644)

				decrypted := false
				for _, pw := range uniquePasswords {
					conf := model.NewAESConfiguration(pw, pw, 256)
					if decErr := api.DecryptFile(encPath, decPath, conf); decErr == nil {
						decrypted = true
						break
					}
				}
				if decrypted {
					os.Remove(encPath)
				} else {
					// PDF is not encrypted or uses unknown encryption — use as-is
					os.Rename(encPath, decPath)
				}
				filenames = append(filenames, decPath)
			}

			skipMerge := false
			for i := range filenames {
				if retryErr := retry(5, 2*time.Second, func() error {
					err := api.RemovePagesFile(filenames[i], "", []string{"2-"}, nil)
					if err != nil {
						fmt.Printf("Removing extra pages failed: %s\n", err)
					}
					return err
				}); retryErr != nil {
					fmt.Printf("Skipping merge for %s after repeated RemovePages failure: %s\n", completeName, retryErr)
					skipMerge = true
					break
				}
			}

			if !skipMerge {
				if mergeErr := api.MergeCreateFile(filenames, completeName, false, nil); mergeErr != nil {
					fmt.Printf("Merge failed for %s: %s\n", completeName, mergeErr)
				} else {
					fmt.Println("Saved:", completeName)
				}
			}

			for _, fileName := range filenames {
				os.Remove(fileName)
			}
		}

		offset += len(library.Data)
		if len(library.Data) < pageSize {
			break
		}
	}

	fmt.Println("Done.")
}

func login(client *http.Client, username, password, fingerprint string, newsstandID int) (LoginResponse, error) {
	fmt.Println("Logging in...")

	payload := map[string]interface{}{
		"email":    username,
		"password": password,
		"device": map[string]string{
			"name":        "Windows Chrome",
			"fingerprint": fingerprint,
			"device_type": "Desktop",
			"client_type": "Web",
		},
		"newsstand": map[string]interface{}{
			"currency": "USD", "id": newsstandID, "country": "US", "name": "United States",
			"cc": "us", "localeCode": "en_US", "userLang": "en_US", "userCountry": "US",
			"userCurrency": "USD",
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return LoginResponse{}, fmt.Errorf("failed to marshal login payload: %w", err)
	}

	req, err := http.NewRequest("POST", zinioBase+"/api/x7b9q-sync", bytes.NewBuffer(body))
	if err != nil {
		return LoginResponse{}, fmt.Errorf("failed to create login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", zinioUserAgent)
	req.Header.Set("Origin", zinioBase)
	req.Header.Set("Referer", zinioBase+"/sign-in")

	resp, err := client.Do(req)
	if err != nil {
		return LoginResponse{}, fmt.Errorf("login request failed: %w", err)
	}
	defer resp.Body.Close()

	data, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return LoginResponse{}, fmt.Errorf("failed to read login response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return LoginResponse{}, formatHTTPError("login", resp, data)
	}

	var result LoginResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return LoginResponse{}, fmt.Errorf("failed to parse login response: %w", err)
	}
	return result, nil
}

func (z *ZinioClient) fetchLibrary(limit, offset int) (LibraryResponse, error) {
	z.ensureFreshSession()
	for attempt := 0; attempt < 2; attempt++ {
		u := fmt.Sprintf("%s/api/newsstand/newsstands/%d/users/%s/library-issues?limit=%d&offset=%d&sort=-added_at",
			z.apiBase(), z.newsstandID, z.userID, limit, offset)

		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			return LibraryResponse{}, fmt.Errorf("failed to create library request: %w", err)
		}
		req.Header.Set("User-Agent", z.userAgent())
		req.Header.Set("Origin", zinioBase)
		req.Header.Set("Referer", zinioBase+"/my-library")

		resp, err := z.http.Do(req)
		if err != nil {
			return LibraryResponse{}, fmt.Errorf("library request failed: %w", err)
		}

		data, readErr := ioutil.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return LibraryResponse{}, fmt.Errorf("failed to read library response: %w", readErr)
		}

		if resp.StatusCode == 401 && attempt == 0 {
			fmt.Println("Library 401, refreshing session...")
			if !z.relogin() {
				return LibraryResponse{}, fmt.Errorf("library %w: re-authentication failed", errReauthRequired)
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			return LibraryResponse{}, formatHTTPError("library", resp, data)
		}

		fmt.Println("Library response:", string(data)[:min(len(string(data)), 200)])
		var result LibraryResponse
		if err := json.Unmarshal(data, &result); err != nil {
			return LibraryResponse{}, fmt.Errorf("failed to parse library response: %w", err)
		}
		return result, nil
	}
	return LibraryResponse{}, fmt.Errorf("library fetch failed after re-authentication")
}

func (z *ZinioClient) fetchReaderContent(issueID int) (ReaderContent, error) {
	z.ensureFreshSession()
	for attempt := 0; attempt < 2; attempt++ {
		u := fmt.Sprintf("%s/api/reader/content?issue_id=%d&newsstand_id=%d&user_id=%s",
			z.apiBase(), issueID, z.newsstandID, url.QueryEscape(z.userID))

		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			return ReaderContent{}, fmt.Errorf("failed to create reader request for issue %d: %w", issueID, err)
		}
		req.Header.Set("User-Agent", z.userAgent())
		req.Header.Set("Origin", zinioBase)
		req.Header.Set("Referer", zinioBase+"/my-library")

		resp, err := z.http.Do(req)
		if err != nil {
			return ReaderContent{}, fmt.Errorf("reader content fetch failed for issue %d: %w", issueID, err)
		}

		data, readErr := ioutil.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return ReaderContent{}, fmt.Errorf("failed to read reader response for issue %d: %w", issueID, readErr)
		}

		if resp.StatusCode == 401 && attempt == 0 {
			fmt.Println("Reader 401, refreshing session...")
			if !z.relogin() {
				return ReaderContent{}, fmt.Errorf("reader %w: session refresh failed", errReauthRequired)
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			return ReaderContent{}, formatHTTPError(fmt.Sprintf("reader (issue %d)", issueID), resp, data)
		}

		var result ReaderContent
		if err := json.Unmarshal(data, &result); err != nil {
			return ReaderContent{}, fmt.Errorf("failed to parse reader response for issue %d: %w", issueID, err)
		}
		fmt.Printf("Issue %d: %d pages\n", issueID, len(result.Data.Pages))
		return result, nil
	}
	return ReaderContent{}, fmt.Errorf("reader %w: failed after session refresh", errReauthRequired)
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	if os.IsPermission(err) {
		fmt.Println("Permission denied:", filename)
		return true
	}
	return !info.IsDir()
}

func retry(attempts int, sleep time.Duration, f func() error) error {
	for i := 0; ; i++ {
		err := f()
		if err == nil {
			return nil
		}
		if i >= attempts-1 {
			return fmt.Errorf("after %d attempts, last error: %s", attempts, err)
		}
		time.Sleep(sleep)
		fmt.Println("retrying after error:", err)
	}
}

var badCharacters = []string{"/", "\\", "<", ">", ":", "\"", "|", "?", "*"}

func RemoveBadCharacters(input string) string {
	temp := input
	for _, badChar := range badCharacters {
		temp = strings.Replace(temp, badChar, "_", -1)
	}
	return stringsx.Clean(temp)
}

var letters = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")

func randSeq(n int) string {
	rand.Seed(time.Now().UnixNano())
	b := make([]rune, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
