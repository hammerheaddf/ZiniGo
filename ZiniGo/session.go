package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

const (
	defaultProjectID            = 99
	proactiveRefreshWindow      = 20 * time.Minute
	defaultSessionCacheFilename = ".zinigo-session.json"
	defaultAuthWaitTimeout      = 15 * time.Minute
	firefoxPollInterval         = 5 * time.Second
)

// ZinioDevice represents a registered device payload expected by POST /api/refresh_token.
type ZinioDevice struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	DeviceType  string `json:"device_type"`
	ClientType  string `json:"client_type"`
}

// CachedCookie is a JSON-serializable snapshot of an HTTP cookie for persisting refreshed sessions.
type CachedCookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Path     string    `json:"path,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	HttpOnly bool      `json:"http_only,omitempty"`
}

// CachedSession stores refreshed auth cookies and discovered device fingerprints between runs.
type CachedSession struct {
	UserID    string         `json:"user_id,omitempty"`
	Devices   []ZinioDevice  `json:"devices,omitempty"`
	Cookies   []CachedCookie `json:"cookies,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
}

func (z *ZinioClient) userAgent() string {
	if z.useFirefox {
		switch runtime.GOOS {
		case "darwin":
			return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0"
		case "windows":
			return "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
		default:
			return "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0"
		}
	}
	return zinioUserAgent
}

func (z *ZinioClient) projectIDOrDefault() int {
	if z.projectID > 0 {
		return z.projectID
	}
	return defaultProjectID
}

// cookieJWTExpiry returns the latest JWT "exp" timestamp among cookies with the given name.
func cookieJWTExpiry(cookies []*http.Cookie, name string) (time.Time, bool) {
	var latest time.Time
	found := false
	for _, c := range cookies {
		if c == nil || c.Name != name || c.Value == "" {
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
		exp := gjson.GetBytes(payload, "exp")
		if exp.Exists() && exp.Int() > 0 {
			t := time.Unix(exp.Int(), 0)
			if !found || t.After(latest) {
				latest = t
				found = true
			}
		}
	}
	return latest, found
}

func zwrtExpiryFromCookies(cookies []*http.Cookie) (time.Time, bool) {
	return cookieJWTExpiry(cookies, "zwrt")
}

func zwrrtExpiryFromCookies(cookies []*http.Cookie) (time.Time, bool) {
	return cookieJWTExpiry(cookies, "zwrrt")
}

func (z *ZinioClient) jarCookiesForPath(path string) []*http.Cookie {
	if z.http == nil || z.http.Jar == nil {
		return nil
	}
	base := strings.TrimRight(z.apiBase(), "/")
	u, err := url.Parse(base + path)
	if err != nil {
		return nil
	}
	return z.http.Jar.Cookies(u)
}

// currentZWRTExpiry inspects cookies matching /api (where Zinio scopes zwrt).
func (z *ZinioClient) currentZWRTExpiry() (time.Time, bool) {
	return zwrtExpiryFromCookies(z.jarCookiesForPath("/api"))
}

// currentZWRRTExpiry inspects cookies matching /api/refresh_token (where Zinio scopes zwrrt).
func (z *ZinioClient) currentZWRRTExpiry() (time.Time, bool) {
	return zwrrtExpiryFromCookies(z.jarCookiesForPath("/api/refresh_token"))
}

func (z *ZinioClient) hasCookieAtPath(name, path string) bool {
	for _, c := range z.jarCookiesForPath(path) {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}

// clearConflictingCookiePaths removes duplicate cookies with the same name on other common
// Zinio paths so net/http never sends two zwrt or zwrrt values in the same Cookie header.
func (z *ZinioClient) clearConflictingCookiePaths(name, keepPath string) {
	if z.http == nil || z.http.Jar == nil {
		return
	}
	if keepPath == "" {
		keepPath = "/"
	}
	base := strings.TrimRight(z.apiBase(), "/")
	u, err := url.Parse(base)
	if err != nil {
		return
	}
	for _, p := range []string{"/", "/api", "/api/refresh_token"} {
		if p == keepPath {
			continue
		}
		z.http.Jar.SetCookies(u, []*http.Cookie{{
			Name:    name,
			Value:   "",
			Path:    p,
			MaxAge:  -1,
			Expires: time.Unix(0, 0),
		}})
	}
}

// recordJarCookie keeps track of cookie metadata (path/expiry/flags) since http.CookieJar.Cookies
// strips Path/Expires/Secure/HttpOnly when returning cookies.
func (z *ZinioClient) recordJarCookie(c *http.Cookie) {
	if c == nil || c.Name == "" {
		return
	}
	if z.cookieMeta == nil {
		z.cookieMeta = map[string]CachedCookie{}
	}
	if c.MaxAge < 0 || (c.Value == "" && !c.Expires.IsZero() && c.Expires.Before(time.Now())) {
		delete(z.cookieMeta, c.Name)
		return
	}
	p := c.Path
	if p == "" {
		p = "/"
	}
	z.cookieMeta[c.Name] = CachedCookie{
		Name:     c.Name,
		Value:    c.Value,
		Path:     p,
		Expires:  c.Expires,
		Secure:   c.Secure,
		HttpOnly: c.HttpOnly,
	}
}

// mergeCookiesIfFresher selectively imports cookies into z.http.Jar without ever clobbering
// a fresher in-memory zwrt or zwrrt (e.g. rotated by /api/refresh_token).
// Returns true if zwrt was upgraded to a valid token with >5 minutes remaining.
func (z *ZinioClient) mergeCookiesIfFresher(incoming []*http.Cookie) bool {
	if z.http == nil || z.http.Jar == nil || len(incoming) == 0 {
		return false
	}

	curZWRTExp, hasCurZWRT := z.currentZWRTExpiry()
	inZWRTExp, hasInZWRT := zwrtExpiryFromCookies(incoming)

	curZWRRTExp, hasCurZWRRT := z.currentZWRRTExpiry()
	inZWRRTExp, hasInZWRRT := zwrrtExpiryFromCookies(incoming)

	upgradeZWRT := false
	if hasInZWRT {
		if !hasCurZWRT || inZWRTExp.After(curZWRTExp) {
			upgradeZWRT = true
		}
	} else if !hasCurZWRT && !z.hasCookieAtPath("zwrt", "/api") {
		// Non-JWT / opaque zwrt fallback when jar has none.
		upgradeZWRT = true
	}

	upgradeZWRRT := false
	if hasInZWRRT {
		if !hasCurZWRRT || inZWRRTExp.After(curZWRRTExp) {
			upgradeZWRRT = true
		}
	} else if !hasCurZWRRT && !z.hasCookieAtPath("zwrrt", "/api/refresh_token") {
		upgradeZWRRT = true
	}

	var toSeed []*http.Cookie
	for _, c := range incoming {
		if c == nil || c.Name == "" || c.Value == "" {
			continue
		}
		switch c.Name {
		case "zwrt":
			if !upgradeZWRT {
				continue
			}
			z.clearConflictingCookiePaths("zwrt", c.Path)
			toSeed = append(toSeed, c)
		case "zwrrt":
			if !upgradeZWRRT {
				continue
			}
			z.clearConflictingCookiePaths("zwrrt", c.Path)
			toSeed = append(toSeed, c)
		case "_hc", "zogin":
			// Only replace session companion cookies when upgrading auth tokens or if missing.
			if upgradeZWRT || upgradeZWRRT || !z.hasCookieAtPath(c.Name, "/api") {
				toSeed = append(toSeed, c)
			}
		case "aws-waf-token":
			if existing, ok := z.cookieMeta["aws-waf-token"]; ok && !existing.Expires.IsZero() && !c.Expires.IsZero() && !c.Expires.After(existing.Expires) {
				continue
			}
			toSeed = append(toSeed, c)
		default:
			toSeed = append(toSeed, c)
		}
	}

	if len(toSeed) > 0 {
		if err := seedCookieSlice(z.http.Jar, z.apiBase(), toSeed); err == nil {
			for _, c := range toSeed {
				z.recordJarCookie(c)
			}
		}
	}

	return upgradeZWRT && hasInZWRT && time.Until(inZWRTExp) > 5*time.Minute
}

func (z *ZinioClient) logSessionTokenStatus() {
	zwrtExp, hasZWRT := z.currentZWRTExpiry()
	zwrrtExp, hasZWRRT := z.currentZWRRTExpiry()

	parts := []string{}
	if hasZWRT {
		rem := time.Until(zwrtExp).Round(time.Minute)
		if rem > 0 {
			parts = append(parts, fmt.Sprintf("zwrt valid for %s", rem))
		} else {
			parts = append(parts, fmt.Sprintf("zwrt expired %s ago", (-rem)))
		}
	}
	if hasZWRRT {
		rem := time.Until(zwrrtExp).Round(time.Hour)
		if rem > 0 {
			parts = append(parts, fmt.Sprintf("zwrrt valid for %s", rem))
		} else {
			parts = append(parts, "zwrrt expired")
		}
	}
	if len(parts) > 0 {
		fmt.Println("Session tokens:", strings.Join(parts, " | "))
	}
}

// discoverRegisteredDevices fetches the user's registered devices from Zinio's device-limit
// API while zwrt is valid so POST /api/refresh_token can send the real registered device
// fingerprint instead of a random placeholder.
func (z *ZinioClient) discoverRegisteredDevices() error {
	if z.userID == "" {
		return nil
	}
	u := fmt.Sprintf("%s/api/device-limit/projects/%d/users/%s/devices",
		strings.TrimRight(z.apiBase(), "/"), z.projectIDOrDefault(), url.PathEscape(z.userID))

	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return fmt.Errorf("failed to create devices request: %w", err)
	}
	req.Header.Set("User-Agent", z.userAgent())
	req.Header.Set("Origin", zinioBase)
	req.Header.Set("Referer", zinioBase+"/my-library")

	resp, err := z.http.Do(req)
	if err != nil {
		return fmt.Errorf("devices request failed: %w", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("failed to read devices response: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return formatHTTPError("devices", resp, body)
	}

	discovered := parseRegisteredDevices(body)
	if len(discovered) == 0 {
		return nil
	}

	z.mergeDiscoveredDevices(discovered)
	fmt.Printf("Discovered %d registered Zinio device(s) for token refresh\n", len(discovered))
	z.saveSessionCache()
	return nil
}

func parseRegisteredDevices(body []byte) []ZinioDevice {
	var rawList gjson.Result
	if data := gjson.GetBytes(body, "data"); data.IsArray() {
		rawList = data
	} else if nested := gjson.GetBytes(body, "data.devices"); nested.IsArray() {
		rawList = nested
	} else if root := gjson.ParseBytes(body); root.IsArray() {
		rawList = root
	} else {
		return nil
	}

	var devices []ZinioDevice
	rawList.ForEach(func(_, item gjson.Result) bool {
		fp := strings.TrimSpace(item.Get("fingerprint").String())
		if fp == "" {
			return true
		}
		name := strings.TrimSpace(item.Get("device_name").String())
		if name == "" {
			name = strings.TrimSpace(item.Get("name").String())
		}
		if name == "" {
			name = "Linux Firefox"
		}
		devType := strings.TrimSpace(item.Get("device_type").String())
		if devType == "" {
			devType = "Desktop"
		}
		clientType := strings.TrimSpace(item.Get("client_type").String())
		if clientType == "" {
			clientType = "Web"
		}
		devices = append(devices, ZinioDevice{
			Name:        name,
			Fingerprint: fp,
			DeviceType:  devType,
			ClientType:  clientType,
		})
		return true
	})
	return devices
}

func (z *ZinioClient) mergeDiscoveredDevices(devices []ZinioDevice) {
	seen := map[string]bool{}
	var merged []ZinioDevice
	add := func(d ZinioDevice) {
		if d.Fingerprint == "" {
			return
		}
		key := d.Fingerprint + "|" + d.Name
		if seen[key] {
			return
		}
		seen[key] = true
		merged = append(merged, d)
	}

	if z.activeDevice != nil {
		add(*z.activeDevice)
	}
	for _, d := range devices {
		add(d)
	}
	for _, d := range z.devices {
		add(d)
	}

	sort.SliceStable(merged, func(i, j int) bool {
		return scoreDeviceForClient(merged[i], z.useFirefox) > scoreDeviceForClient(merged[j], z.useFirefox)
	})
	z.devices = merged
}

func scoreDeviceForClient(d ZinioDevice, useFirefox bool) int {
	score := 0
	nameLower := strings.ToLower(d.Name)
	if strings.EqualFold(d.ClientType, "Web") {
		score += 50
	}
	if strings.EqualFold(d.DeviceType, "Desktop") {
		score += 20
	}
	if useFirefox {
		if strings.Contains(nameLower, "firefox") {
			score += 100
		}
		switch runtime.GOOS {
		case "linux":
			if strings.Contains(nameLower, "linux") || strings.Contains(nameLower, "ubuntu") {
				score += 40
			}
		case "darwin":
			if strings.Contains(nameLower, "mac") || strings.Contains(nameLower, "os x") {
				score += 40
			}
		case "windows":
			if strings.Contains(nameLower, "windows") {
				score += 40
			}
		}
	}
	return score
}

func (z *ZinioClient) candidateRefreshDevices() []ZinioDevice {
	var out []ZinioDevice
	seen := map[string]bool{}
	add := func(d ZinioDevice) {
		if d.Fingerprint == "" {
			return
		}
		if d.Name == "" {
			if z.useFirefox {
				d.Name = "Linux Firefox"
			} else {
				d.Name = "Windows Chrome"
			}
		}
		if d.DeviceType == "" {
			d.DeviceType = "Desktop"
		}
		if d.ClientType == "" {
			d.ClientType = "Web"
		}
		key := d.Fingerprint + "|" + d.Name
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, d)
	}

	if z.activeDevice != nil {
		add(*z.activeDevice)
	}
	for _, d := range z.devices {
		add(d)
	}
	if z.fingerprint != "" {
		fallbackName := "Windows Chrome"
		if z.useFirefox {
			fallbackName = "Linux Firefox"
		}
		add(ZinioDevice{
			Name:        fallbackName,
			Fingerprint: z.fingerprint,
			DeviceType:  "Desktop",
			ClientType:  "Web",
		})
	}
	return out
}

// refreshAccessTokenWithDevice sends POST /api/refresh_token using an isolated HTTP client
// (without z.http.Jar) so a 401 response's "Set-Cookie: zwrt=; zwrrt=;" clear headers NEVER
// wipe the client's existing auth cookies. Only a 200 OK response updates z.http.Jar.
func (z *ZinioClient) refreshAccessTokenWithDevice(dev ZinioDevice) error {
	payload := map[string]interface{}{
		"device": dev,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal refresh_token payload: %w", err)
	}

	refreshURLStr := strings.TrimRight(z.apiBase(), "/") + "/api/refresh_token"
	refreshURL, err := url.Parse(refreshURLStr)
	if err != nil {
		return fmt.Errorf("invalid refresh_token URL: %w", err)
	}

	req, err := http.NewRequest("POST", refreshURLStr, bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("failed to create refresh_token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", z.userAgent())
	req.Header.Set("Origin", zinioBase)
	req.Header.Set("Referer", zinioBase+"/my-library")

	// Attach cookies from z.http.Jar manually so the isolated client sends the exact Cookie header.
	for _, c := range z.http.Jar.Cookies(refreshURL) {
		req.AddCookie(c)
	}

	// Use an isolated client (no Jar) so failed refresh responses cannot erase z.http.Jar cookies.
	isolatedClient := &http.Client{
		Timeout:   z.http.Timeout,
		Transport: z.http.Transport,
	}
	resp, err := isolatedClient.Do(req)
	if err != nil {
		return fmt.Errorf("refresh_token request failed: %w", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return formatHTTPError("refresh_token", resp, respBody)
	}

	// Apply returned Set-Cookie headers into z.http.Jar only on HTTP 200.
	respCookies := resp.Cookies()
	if len(respCookies) == 0 {
		return fmt.Errorf("refresh_token returned HTTP 200 but set no cookies")
	}

	var toApply []*http.Cookie
	for _, c := range respCookies {
		if c.Value == "" || c.MaxAge < 0 {
			continue
		}
		if c.Name == "zwrt" || c.Name == "zwrrt" {
			z.clearConflictingCookiePaths(c.Name, c.Path)
		}
		toApply = append(toApply, c)
	}
	if len(toApply) == 0 {
		return fmt.Errorf("refresh_token returned HTTP 200 but cleared cookies instead of renewing")
	}

	z.http.Jar.SetCookies(refreshURL, toApply)
	for _, c := range toApply {
		z.recordJarCookie(c)
	}

	// Verify we now hold a valid (unexpired) zwrt token if JWT exp is present.
	if exp, ok := z.currentZWRTExpiry(); ok && time.Until(exp) <= 0 {
		return fmt.Errorf("refresh_token returned an already-expired zwrt token")
	}

	winDev := dev
	z.activeDevice = &winDev
	z.saveSessionCache()
	return nil
}

var errNoRefreshToken = errors.New("no zwrrt refresh cookie available")

// refreshAccessToken tries all candidate registered devices against POST /api/refresh_token.
func (z *ZinioClient) refreshAccessToken() error {
	if !z.hasCookieAtPath("zwrrt", "/api/refresh_token") {
		return errNoRefreshToken
	}

	candidates := z.candidateRefreshDevices()
	if len(candidates) == 0 {
		return fmt.Errorf("no device fingerprint available for refresh_token")
	}

	var lastErr error
	for i, dev := range candidates {
		err := z.refreshAccessTokenWithDevice(dev)
		if err == nil {
			return nil
		}
		lastErr = err
		if errors.Is(err, errWAFBlocked) {
			return err
		}
		if i+1 < len(candidates) {
			fmt.Printf("Token refresh with device %q failed (%v); trying next registered device...\n", dev.Name, err)
		}
	}
	return lastErr
}

// waitForFirefoxRenewal polls Firefox's cookies.sqlite until a fresh zwrt appears or timeout expires.
func (z *ZinioClient) waitForFirefoxRenewal() bool {
	if !z.useFirefox || z.authWait <= 0 {
		return false
	}

	fmt.Printf("Auto-refresh failed. Waiting up to %s for a fresh session in Firefox...\n", z.authWait.Round(time.Second))
	fmt.Println("-> Open or reload https://www.zinio.com/my-library in Firefox to continue automatically (Ctrl+C to stop).")

	deadline := time.Now().Add(z.authWait)
	for time.Now().Before(deadline) {
		time.Sleep(firefoxPollInterval)
		if z.refreshFromFirefox() {
			fmt.Println("Detected renewed Zinio session from Firefox — resuming downloads!")
			if err := z.discoverRegisteredDevices(); err != nil {
				fmt.Printf("Note: could not fetch registered devices: %v\n", err)
			}
			z.saveSessionCache()
			return true
		}
	}
	return false
}

func (z *ZinioClient) loadSessionCache() {
	if z.sessionCachePath == "" || !fileExists(z.sessionCachePath) {
		return
	}
	raw, err := os.ReadFile(z.sessionCachePath)
	if err != nil {
		return
	}
	var cached CachedSession
	if err := json.Unmarshal(raw, &cached); err != nil {
		return
	}
	if z.userID != "" && cached.UserID != "" && cached.UserID != z.userID {
		return
	}
	if len(cached.Devices) > 0 {
		z.mergeDiscoveredDevices(cached.Devices)
	}
	if len(cached.Cookies) > 0 {
		now := time.Now()
		var cookies []*http.Cookie
		for _, cc := range cached.Cookies {
			if cc.Name == "" || cc.Value == "" {
				continue
			}
			if !cc.Expires.IsZero() && cc.Expires.Before(now) {
				continue
			}
			cookies = append(cookies, &http.Cookie{
				Name:     cc.Name,
				Value:    cc.Value,
				Path:     cc.Path,
				Expires:  cc.Expires,
				Secure:   cc.Secure,
				HttpOnly: cc.HttpOnly,
			})
		}
		if z.mergeCookiesIfFresher(cookies) {
			if exp, ok := z.currentZWRTExpiry(); ok {
				fmt.Printf("Loaded fresher cached session from %s (zwrt valid for %s)\n", filepath.Base(z.sessionCachePath), time.Until(exp).Round(time.Minute))
			}
		}
	}
}

func (z *ZinioClient) saveSessionCache() {
	if z.sessionCachePath == "" {
		return
	}
	cached := CachedSession{
		UserID:    z.userID,
		Devices:   z.devices,
		UpdatedAt: time.Now().UTC(),
	}

	// Persist current auth/WAF cookies (from cookieMeta + jar) so restarts keep rotated tokens.
	names := make([]string, 0, len(z.cookieMeta))
	for name := range z.cookieMeta {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cc := z.cookieMeta[name]
		if cc.Value == "" {
			continue
		}
		cached.Cookies = append(cached.Cookies, cc)
	}

	data, err := json.MarshalIndent(cached, "", "  ")
	if err != nil {
		return
	}
	tmpPath := z.sessionCachePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return
	}
	_ = os.Rename(tmpPath, z.sessionCachePath)
}
