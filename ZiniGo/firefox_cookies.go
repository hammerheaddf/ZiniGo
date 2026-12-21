package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	_ "modernc.org/sqlite"
)

type firefoxProfile struct {
	Name      string
	Path      string
	IsDefault bool
}

// loadFirefoxZinioCookies locates a Firefox profile (auto-detected if profileHint is empty)
// and reads Zinio cookies from cookies.sqlite (WAL-safe temp copy) plus sessionstore recovery.jsonlz4.
func loadFirefoxZinioCookies(profileHint string) ([]*http.Cookie, string, error) {
	profiles, err := discoverFirefoxProfiles(profileHint)
	if err != nil {
		return nil, "", err
	}
	if len(profiles) == 0 {
		if profileHint != "" {
			return nil, "", fmt.Errorf("Firefox profile %q not found", profileHint)
		}
		return nil, "", fmt.Errorf("no Firefox profiles with cookies.sqlite found")
	}

	type candidate struct {
		profile firefoxProfile
		cookies []*http.Cookie
		score   int
		mtime   time.Time
	}

	var best *candidate
	var lastErr error

	for _, p := range profiles {
		cookies, readErr := readFirefoxProfileCookies(p.Path)
		if readErr != nil {
			lastErr = readErr
			continue
		}
		score := scoreZinioCookies(cookies, p.IsDefault)
		mtime := cookieDBModTime(p.Path)

		if len(cookies) == 0 && profileHint == "" {
			continue
		}

		c := &candidate{
			profile: p,
			cookies: cookies,
			score:   score,
			mtime:   mtime,
		}
		if best == nil || c.score > best.score || (c.score == best.score && c.mtime.After(best.mtime)) {
			best = c
		}
	}

	if best == nil {
		if lastErr != nil {
			return nil, "", fmt.Errorf("failed to read Firefox cookies: %w", lastErr)
		}
		return nil, "", fmt.Errorf("no zinio.com cookies found in any Firefox profile — sign in to zinio.com in Firefox first")
	}
	if len(best.cookies) == 0 {
		return nil, best.profile.Path, fmt.Errorf("no zinio.com cookies found in Firefox profile %q — sign in to zinio.com in Firefox first", best.profile.Path)
	}

	return best.cookies, best.profile.Path, nil
}

func scoreZinioCookies(cookies []*http.Cookie, isDefault bool) int {
	score := len(cookies)
	for _, c := range cookies {
		switch c.Name {
		case "zwrt":
			score += 1000
		case "zwrrt":
			score += 500
		case "aws-waf-token":
			score += 200
		}
	}
	if isDefault {
		score += 10
	}
	return score
}

func cookieDBModTime(profileDir string) time.Time {
	var latest time.Time
	for _, name := range []string{"cookies.sqlite-wal", "cookies.sqlite", filepath.Join("sessionstore-backups", "recovery.jsonlz4")} {
		if info, err := os.Stat(filepath.Join(profileDir, name)); err == nil {
			if info.ModTime().After(latest) {
				latest = info.ModTime()
			}
		}
	}
	return latest
}

func firefoxBaseDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}

	switch runtime.GOOS {
	case "darwin":
		return []string{
			filepath.Join(home, "Library", "Application Support", "Firefox"),
		}
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		return []string{
			filepath.Join(appData, "Mozilla", "Firefox"),
		}
	default: // linux and other unix
		return []string{
			filepath.Join(home, ".mozilla", "firefox"),
			filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
			filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
			filepath.Join(home, ".config", "mozilla", "firefox"),
		}
	}
}

func discoverFirefoxProfiles(profileHint string) ([]firefoxProfile, error) {
	if profileHint != "" {
		expanded := expandTilde(profileHint)
		if info, err := os.Stat(expanded); err == nil {
			if !info.IsDir() && strings.EqualFold(filepath.Base(expanded), "cookies.sqlite") {
				dir := filepath.Dir(expanded)
				return []firefoxProfile{{Name: filepath.Base(dir), Path: dir, IsDefault: true}}, nil
			}
			if info.IsDir() && fileExists(filepath.Join(expanded, "cookies.sqlite")) {
				return []firefoxProfile{{Name: filepath.Base(expanded), Path: expanded, IsDefault: true}}, nil
			}
		}
	}

	seen := map[string]firefoxProfile{}
	for _, base := range firefoxBaseDirs() {
		if info, err := os.Stat(base); err != nil || !info.IsDir() {
			continue
		}

		for _, p := range parseProfilesINI(base) {
			if !fileExists(filepath.Join(p.Path, "cookies.sqlite")) {
				continue
			}
			absPath, err := filepath.Abs(p.Path)
			if err != nil {
				absPath = filepath.Clean(p.Path)
			}
			p.Path = absPath
			if existing, ok := seen[absPath]; !ok || (p.IsDefault && !existing.IsDefault) {
				seen[absPath] = p
			}
		}

		for _, scanDir := range []string{base, filepath.Join(base, "Profiles")} {
			entries, err := os.ReadDir(scanDir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if !entry.IsDir() {
					continue
				}
				candidateDir := filepath.Join(scanDir, entry.Name())
				if !fileExists(filepath.Join(candidateDir, "cookies.sqlite")) {
					continue
				}
				absPath, err := filepath.Abs(candidateDir)
				if err != nil {
					absPath = filepath.Clean(candidateDir)
				}
				if _, ok := seen[absPath]; !ok {
					seen[absPath] = firefoxProfile{
						Name: entry.Name(),
						Path: absPath,
					}
				}
			}
		}
	}

	var result []firefoxProfile
	hintLower := strings.ToLower(strings.TrimSpace(profileHint))
	for _, p := range seen {
		if hintLower != "" {
			baseLower := strings.ToLower(filepath.Base(p.Path))
			nameLower := strings.ToLower(p.Name)
			if baseLower != hintLower && nameLower != hintLower && !strings.HasSuffix(baseLower, "."+hintLower) {
				continue
			}
		}
		result = append(result, p)
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].IsDefault != result[j].IsDefault {
			return result[i].IsDefault
		}
		return result[i].Path < result[j].Path
	})
	return result, nil
}

func expandTilde(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

func parseProfilesINI(baseDir string) []firefoxProfile {
	iniPath := filepath.Join(baseDir, "profiles.ini")
	raw, err := os.ReadFile(iniPath)
	if err != nil {
		return nil
	}

	var profiles []firefoxProfile
	installDefaults := map[string]bool{}

	var section string
	var curName, curPath string
	var curRelative = true
	var curDefault bool

	flushProfile := func() {
		if !strings.HasPrefix(section, "Profile") || curPath == "" {
			return
		}
		fullPath := curPath
		if curRelative {
			fullPath = filepath.Join(baseDir, filepath.FromSlash(curPath))
		}
		profiles = append(profiles, firefoxProfile{
			Name:      curName,
			Path:      fullPath,
			IsDefault: curDefault,
		})
	}

	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushProfile()
			section = line[1 : len(line)-1]
			curName, curPath = "", ""
			curRelative = true
			curDefault = false
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		if strings.HasPrefix(section, "Install") {
			if key == "Default" && val != "" {
				installDefaults[filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(val)))] = true
			}
			continue
		}
		if strings.HasPrefix(section, "Profile") {
			switch key {
			case "Name":
				curName = val
			case "Path":
				curPath = val
			case "IsRelative":
				curRelative = val != "0"
			case "Default":
				curDefault = val == "1"
			}
		}
	}
	flushProfile()

	for i := range profiles {
		if installDefaults[filepath.Clean(profiles[i].Path)] {
			profiles[i].IsDefault = true
		}
	}
	return profiles
}

func readFirefoxProfileCookies(profileDir string) ([]*http.Cookie, error) {
	sqliteCookies, err := readFirefoxCookiesSQLite(profileDir)
	if err != nil {
		return nil, err
	}

	sessionCookies, _ := readFirefoxSessionStoreCookies(profileDir)

	// Deduplicate by name, preferring newer expiry first, then www.zinio.com over .zinio.com, then SQLite over sessionstore.
	type chosen struct {
		cookie *http.Cookie
		expiry int64
		rank   int
	}
	byName := map[string]chosen{}

	addCookie := func(entry firefoxCookieEntry, sourceBonus int) {
		c := entry.cookie
		if c == nil || c.Name == "" {
			return
		}
		rank := sourceBonus
		if strings.EqualFold(entry.host, "www.zinio.com") {
			rank += 10
		}
		cur, exists := byName[c.Name]
		if !exists || entry.expiry > cur.expiry || (entry.expiry == cur.expiry && rank > cur.rank) {
			byName[c.Name] = chosen{cookie: c, expiry: entry.expiry, rank: rank}
		}
	}

	for _, entry := range sqliteCookies {
		addCookie(entry, 2)
	}
	for _, entry := range sessionCookies {
		addCookie(entry, 1)
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	result := make([]*http.Cookie, 0, len(names))
	for _, name := range names {
		result = append(result, byName[name].cookie)
	}
	return result, nil
}

// readFirefoxZinioUserID reads Zinio's stored user ID ("zinio_id") from Firefox's
// localStorage SQLite DB for https://www.zinio.com, if present.
func readFirefoxZinioUserID(profileDir string) string {
	lsDB := filepath.Join(profileDir, "storage", "default", "https+++www.zinio.com", "ls", "data.sqlite")
	if !fileExists(lsDB) {
		return ""
	}

	tmpDir, err := os.MkdirTemp("", "zinigo-firefox-ls-*")
	if err != nil {
		return ""
	}
	defer os.RemoveAll(tmpDir)

	dstDB := filepath.Join(tmpDir, "data.sqlite")
	if err := copyFile(lsDB, dstDB); err != nil {
		return ""
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if fileExists(lsDB + suffix) {
			_ = copyFile(lsDB+suffix, dstDB+suffix)
		}
	}

	db, err := sql.Open("sqlite", dstDB)
	if err != nil {
		return ""
	}
	defer db.Close()

	var raw []byte
	var compType int
	err = db.QueryRow(`SELECT value, compression_type FROM data WHERE key = 'zinio_id' LIMIT 1`).Scan(&raw, &compType)
	if err != nil || compType != 0 || len(raw) == 0 {
		return ""
	}
	uid := strings.TrimSpace(strings.Trim(string(raw), "\"'\x00"))
	return uid
}

type firefoxCookieEntry struct {
	host   string
	expiry int64
	cookie *http.Cookie
}

func readFirefoxCookiesSQLite(profileDir string) ([]firefoxCookieEntry, error) {
	srcDB := filepath.Join(profileDir, "cookies.sqlite")
	if !fileExists(srcDB) {
		return nil, fmt.Errorf("cookies.sqlite not found in %s", profileDir)
	}

	tmpDir, err := os.MkdirTemp("", "zinigo-firefox-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	dstDB := filepath.Join(tmpDir, "cookies.sqlite")
	if err := copyFile(srcDB, dstDB); err != nil {
		return nil, fmt.Errorf("failed to copy cookies.sqlite: %w", err)
	}
	// Copy WAL/SHM companions if present so live Firefox cookies are visible without locking Firefox.
	for _, suffix := range []string{"-wal", "-shm"} {
		srcSidecar := srcDB + suffix
		if fileExists(srcSidecar) {
			_ = copyFile(srcSidecar, dstDB+suffix)
		}
	}

	db, err := sql.Open("sqlite", dstDB)
	if err != nil {
		return nil, fmt.Errorf("failed to open copied cookies.sqlite: %w", err)
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT name, value, host, path, expiry, isSecure, isHttpOnly
		FROM moz_cookies
		WHERE host = 'zinio.com'
		   OR host = '.zinio.com'
		   OR host = 'www.zinio.com'
		   OR host LIKE '%.zinio.com'
		ORDER BY expiry DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query moz_cookies: %w", err)
	}
	defer rows.Close()

	now := time.Now().Unix()
	var entries []firefoxCookieEntry
	for rows.Next() {
		var name, value, host, path string
		var expiry int64
		var isSecure, isHTTPOnly int
		if scanErr := rows.Scan(&name, &value, &host, &path, &expiry, &isSecure, &isHTTPOnly); scanErr != nil {
			return nil, fmt.Errorf("failed to scan cookie row: %w", scanErr)
		}
		if expiry > 1e12 {
			expiry /= 1000
		}
		if expiry > 0 && expiry < now {
			continue
		}
		var expTime time.Time
		if expiry > 0 {
			expTime = time.Unix(expiry, 0)
		}
		entries = append(entries, firefoxCookieEntry{
			host:   host,
			expiry: expiry,
			cookie: &http.Cookie{
				Name:     name,
				Value:    value,
				Path:     path,
				Expires:  expTime,
				Secure:   isSecure != 0,
				HttpOnly: isHTTPOnly != 0,
			},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating moz_cookies: %w", err)
	}
	return entries, nil
}

func readFirefoxSessionStoreCookies(profileDir string) ([]firefoxCookieEntry, error) {
	candidates := []string{
		filepath.Join(profileDir, "sessionstore-backups", "recovery.jsonlz4"),
		filepath.Join(profileDir, "sessionstore.jsonlz4"),
	}
	var raw []byte
	var err error
	for _, p := range candidates {
		raw, err = os.ReadFile(p)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}

	jsonBytes, err := decompressMozLZ4(raw)
	if err != nil {
		return nil, err
	}

	var entries []firefoxCookieEntry
	gjson.GetBytes(jsonBytes, "cookies").ForEach(func(_, val gjson.Result) bool {
		host := val.Get("host").String()
		if !isZinioHost(host) {
			return true
		}
		name := val.Get("name").String()
		value := val.Get("value").String()
		if name == "" {
			return true
		}
		entries = append(entries, firefoxCookieEntry{
			host: host,
			cookie: &http.Cookie{
				Name:     name,
				Value:    value,
				Path:     val.Get("path").String(),
				Secure:   val.Get("secure").Bool(),
				HttpOnly: val.Get("httponly").Bool(),
			},
		})
		return true
	})
	return entries, nil
}

func isZinioHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "zinio.com" || h == ".zinio.com" || strings.HasSuffix(h, ".zinio.com")
}

var mozLZ4Magic = []byte("mozLz40\x00")

const maxMozLZ4Size = 128 * 1024 * 1024 // 128 MiB safety cap

// decompressMozLZ4 decodes Firefox's mozLz40\0 framed raw LZ4 block format.
func decompressMozLZ4(data []byte) ([]byte, error) {
	if len(data) < len(mozLZ4Magic)+4 || !bytes.Equal(data[:len(mozLZ4Magic)], mozLZ4Magic) {
		return nil, fmt.Errorf("invalid mozLz40 header")
	}
	expectedLen := int(binary.LittleEndian.Uint32(data[len(mozLZ4Magic) : len(mozLZ4Magic)+4]))
	if expectedLen < 0 || expectedLen > maxMozLZ4Size {
		return nil, fmt.Errorf("unexpected mozLz40 uncompressed size: %d", expectedLen)
	}
	return decompressLZ4Block(data[len(mozLZ4Magic)+4:], expectedLen)
}

func decompressLZ4Block(src []byte, expectedLen int) ([]byte, error) {
	dst := make([]byte, 0, expectedLen)
	i := 0
	for i < len(src) {
		token := int(src[i])
		i++

		litLen := token >> 4
		if litLen == 15 {
			for {
				if i >= len(src) {
					return nil, fmt.Errorf("truncated lz4 literal length")
				}
				b := int(src[i])
				i++
				litLen += b
				if b != 255 {
					break
				}
			}
		}
		if i+litLen > len(src) {
			return nil, fmt.Errorf("truncated lz4 literals")
		}
		dst = append(dst, src[i:i+litLen]...)
		i += litLen

		if i >= len(src) {
			break
		}

		if i+2 > len(src) {
			return nil, fmt.Errorf("truncated lz4 offset")
		}
		offset := int(src[i]) | (int(src[i+1]) << 8)
		i += 2
		if offset == 0 || offset > len(dst) {
			return nil, fmt.Errorf("invalid lz4 match offset %d (output len %d)", offset, len(dst))
		}

		matchLen := (token & 0x0f) + 4
		if (token & 0x0f) == 15 {
			for {
				if i >= len(src) {
					return nil, fmt.Errorf("truncated lz4 match length")
				}
				b := int(src[i])
				i++
				matchLen += b
				if b != 255 {
					break
				}
			}
		}
		if len(dst)+matchLen > maxMozLZ4Size {
			return nil, fmt.Errorf("lz4 output exceeds safety cap")
		}

		matchPos := len(dst) - offset
		for j := 0; j < matchLen; j++ {
			dst = append(dst, dst[matchPos+j])
		}
	}
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}
