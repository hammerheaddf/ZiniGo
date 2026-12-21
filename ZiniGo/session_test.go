package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func makeTestJWT(exp time.Time) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
	return h + "." + p + ".sig"
}

func TestPathScopedZWRTAndZWRRTExpiry(t *testing.T) {
	zc := newZinioClient("", "", "fp", 101)
	zwrtExp := time.Now().Add(90 * time.Minute).Truncate(time.Second)
	zwrrtExp := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)

	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: makeTestJWT(zwrtExp), Path: "/api", Secure: true, HttpOnly: true},
		{Name: "zwrrt", Value: makeTestJWT(zwrrtExp), Path: "/api/refresh_token", Secure: true, HttpOnly: true},
	})

	gotZWRT, ok := zc.currentZWRTExpiry()
	if !ok {
		t.Fatal("expected currentZWRTExpiry() to find Path=/api zwrt cookie")
	}
	if !gotZWRT.Equal(zwrtExp) {
		t.Errorf("currentZWRTExpiry() = %v, want %v", gotZWRT, zwrtExp)
	}

	gotZWRRT, ok := zc.currentZWRRTExpiry()
	if !ok {
		t.Fatal("expected currentZWRRTExpiry() to find Path=/api/refresh_token zwrrt cookie")
	}
	if !gotZWRRT.Equal(zwrrtExp) {
		t.Errorf("currentZWRRTExpiry() = %v, want %v", gotZWRRT, zwrrtExp)
	}
}

func TestRefreshAccessTokenDoesNotWipeJarOn401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/refresh_token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Simulate Zinio's real 401 response that clears zwrt and zwrrt via Set-Cookie.
		http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: "", Path: "/api", MaxAge: -1})
		http.SetCookie(w, &http.Cookie{Name: "zwrrt", Value: "", Path: "/api/refresh_token", MaxAge: -1})
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"FAILED TO RENEW ZENITH JWT","internal_code":"APPERR2222"},"status":false}`))
	}))
	defer srv.Close()

	zc := newZinioClient("", "", "wrong-fp", 101)
	zc.baseURL = srv.URL

	zwrtExp := time.Now().Add(15 * time.Minute).Truncate(time.Second)
	zwrrtExp := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: makeTestJWT(zwrtExp), Path: "/api"},
		{Name: "zwrrt", Value: makeTestJWT(zwrrtExp), Path: "/api/refresh_token"},
	})

	if err := zc.refreshAccessToken(); err == nil {
		t.Fatal("expected refreshAccessToken to fail on 401")
	}

	if got, ok := zc.currentZWRTExpiry(); !ok || !got.Equal(zwrtExp) {
		t.Fatalf("expected zwrt to remain intact after 401 refresh failure, got ok=%v exp=%v", ok, got)
	}
	if got, ok := zc.currentZWRRTExpiry(); !ok || !got.Equal(zwrrtExp) {
		t.Fatalf("expected zwrrt to remain intact after 401 refresh failure, got ok=%v exp=%v", ok, got)
	}
}

func TestDiscoverDevicesAndProactiveRefreshUsesRegisteredFingerprint(t *testing.T) {
	newZWRTExp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	newZWRT := makeTestJWT(newZWRTExp)
	newZWRRTExp := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	newZWRRT := makeTestJWT(newZWRRTExp)

	var gotRefreshFP string
	var gotRefreshCookies map[string]string
	refreshCalls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/device-limit/projects/99/users/123456/devices":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"data": [
					{"fingerprint": "iphone-fp-1", "device_name": "iOS Safari", "device_type": "Phone", "client_type": "Web"},
					{"fingerprint": "real-firefox-fp-xyz", "device_name": "Linux Firefox", "device_type": "Desktop", "client_type": "Web"}
				]
			}`))
		case "/api/refresh_token":
			refreshCalls++
			gotRefreshCookies = map[string]string{}
			for _, c := range r.Cookies() {
				gotRefreshCookies[c.Name] = c.Value
			}
			var body struct {
				Device ZinioDevice `json:"device"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotRefreshFP = body.Device.Fingerprint

			if body.Device.Fingerprint != "real-firefox-fp-xyz" {
				http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: "", Path: "/api", MaxAge: -1})
				http.SetCookie(w, &http.Cookie{Name: "zwrrt", Value: "", Path: "/api/refresh_token", MaxAge: -1})
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"FAILED TO RENEW ZENITH JWT","internal_code":"APPERR2222"},"status":false}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: newZWRT, Path: "/api", HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "zwrrt", Value: newZWRRT, Path: "/api/refresh_token", HttpOnly: true})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), ".zinigo-session.json")
	zc := newZinioClient("", "", "random-config-fp", 101)
	zc.baseURL = srv.URL
	zc.userID = "123456"
	zc.sessionMode = true
	zc.useFirefox = true
	zc.firefoxProfileHint = filepath.Join(t.TempDir(), "no-firefox-here")
	zc.sessionCachePath = cachePath

	// Seed Path=/api zwrt expiring in 15m (within 20m proactive window) and Path=/api/refresh_token zwrrt.
	oldZWRT := makeTestJWT(time.Now().Add(15 * time.Minute))
	oldZWRRT := makeTestJWT(time.Now().Add(20 * 24 * time.Hour))
	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: oldZWRT, Path: "/api"},
		{Name: "zwrrt", Value: oldZWRRT, Path: "/api/refresh_token"},
	})

	if err := zc.discoverRegisteredDevices(); err != nil {
		t.Fatalf("discoverRegisteredDevices failed: %v", err)
	}
	if len(zc.devices) != 2 || zc.devices[0].Fingerprint != "real-firefox-fp-xyz" {
		t.Fatalf("expected Linux Firefox device prioritized first, got %+v", zc.devices)
	}

	zc.ensureFreshSession()

	if refreshCalls != 1 {
		t.Fatalf("expected 1 proactive /api/refresh_token call, got %d", refreshCalls)
	}
	if gotRefreshFP != "real-firefox-fp-xyz" {
		t.Errorf("expected discovered fingerprint %q, got %q", "real-firefox-fp-xyz", gotRefreshFP)
	}
	if gotRefreshCookies["zwrrt"] != oldZWRRT {
		t.Errorf("expected zwrrt cookie to be sent to /api/refresh_token")
	}

	gotExp, ok := zc.currentZWRTExpiry()
	if !ok || !gotExp.Equal(newZWRTExp) {
		t.Errorf("expected renewed zwrt exp %v, got ok=%v exp=%v", newZWRTExp, ok, gotExp)
	}

	// Verify session cache persisted the renewed tokens & devices for a fresh client.
	zc2 := newZinioClient("", "", "random-config-fp", 101)
	zc2.baseURL = srv.URL
	zc2.userID = "123456"
	zc2.useFirefox = true
	zc2.sessionCachePath = cachePath
	zc2.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: oldZWRT, Path: "/api"},
		{Name: "zwrrt", Value: oldZWRRT, Path: "/api/refresh_token"},
	})
	zc2.loadSessionCache()

	gotExp2, ok2 := zc2.currentZWRTExpiry()
	if !ok2 || !gotExp2.Equal(newZWRTExp) {
		t.Errorf("expected cached zwrt exp %v to win over older Firefox cookie, got ok=%v exp=%v", newZWRTExp, ok2, gotExp2)
	}
	gotRRT2, okRRT2 := zc2.currentZWRRTExpiry()
	if !okRRT2 || !gotRRT2.Equal(newZWRRTExp) {
		t.Errorf("expected cached zwrrt exp %v to win over older Firefox cookie, got ok=%v exp=%v", newZWRRTExp, okRRT2, gotRRT2)
	}
	if len(zc2.devices) != 2 {
		t.Errorf("expected 2 cached devices restored, got %d", len(zc2.devices))
	}
}

func TestMergeCookiesNeverClobbersFresherZWRTOrZWRRT(t *testing.T) {
	zc := newZinioClient("", "", "fp", 101)

	freshZWRTExp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	freshZWRRTExp := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	staleZWRTExp := time.Now().Add(30 * time.Minute).Truncate(time.Second)
	staleZWRRTExp := time.Now().Add(25 * 24 * time.Hour).Truncate(time.Second)

	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: makeTestJWT(freshZWRTExp), Path: "/api"},
		{Name: "zwrrt", Value: makeTestJWT(freshZWRRTExp), Path: "/api/refresh_token"},
	})

	upgraded := zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: makeTestJWT(staleZWRTExp), Path: "/api"},
		{Name: "zwrrt", Value: makeTestJWT(staleZWRRTExp), Path: "/api/refresh_token"},
	})
	if upgraded {
		t.Error("expected stale Firefox cookies not to report upgrade")
	}

	if got, ok := zc.currentZWRTExpiry(); !ok || !got.Equal(freshZWRTExp) {
		t.Errorf("stale zwrt clobbered fresher zwrt: got %v, want %v", got, freshZWRTExp)
	}
	if got, ok := zc.currentZWRRTExpiry(); !ok || !got.Equal(freshZWRRTExp) {
		t.Errorf("stale zwrrt clobbered fresher zwrrt: got %v, want %v", got, freshZWRRTExp)
	}
}

func TestRefreshFallbackAcrossMultipleDevices(t *testing.T) {
	newZWRTExp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	newZWRT := makeTestJWT(newZWRTExp)

	attempts := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Device ZinioDevice `json:"device"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		attempts = append(attempts, body.Device.Fingerprint)

		// Verify zwrrt is STILL present on the 2nd attempt even though attempt 1 cleared cookies!
		if _, err := r.Cookie("zwrrt"); err != nil {
			t.Errorf("attempt %d missing zwrrt cookie: %v", len(attempts), err)
		}

		if body.Device.Fingerprint != "second-fp" {
			http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: "", Path: "/api", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "zwrrt", Value: "", Path: "/api/refresh_token", MaxAge: -1})
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"FAILED TO RENEW ZENITH JWT","internal_code":"APPERR2222"},"status":false}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "zwrt", Value: newZWRT, Path: "/api"})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":true}`))
	}))
	defer srv.Close()

	zc := newZinioClient("", "", "fallback-fp", 101)
	zc.baseURL = srv.URL
	zc.devices = []ZinioDevice{
		{Name: "Linux Firefox", Fingerprint: "first-fp", DeviceType: "Desktop", ClientType: "Web"},
		{Name: "Windows Firefox", Fingerprint: "second-fp", DeviceType: "Desktop", ClientType: "Web"},
	}
	zc.mergeCookiesIfFresher([]*http.Cookie{
		{Name: "zwrt", Value: makeTestJWT(time.Now().Add(-5 * time.Minute)), Path: "/api"},
		{Name: "zwrrt", Value: makeTestJWT(time.Now().Add(30 * 24 * time.Hour)), Path: "/api/refresh_token"},
	})

	if err := zc.refreshAccessToken(); err != nil {
		t.Fatalf("expected fallback to second device to succeed, got: %v", err)
	}
	if len(attempts) != 2 || attempts[0] != "first-fp" || attempts[1] != "second-fp" {
		t.Errorf("unexpected refresh attempt order: %v", attempts)
	}
	if zc.activeDevice == nil || zc.activeDevice.Fingerprint != "second-fp" {
		t.Errorf("expected activeDevice to remember winning device, got %+v", zc.activeDevice)
	}
}
