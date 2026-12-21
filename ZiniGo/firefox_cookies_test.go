package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadFirefoxProfileCookiesSQLiteWALAndSessionStore(t *testing.T) {
	profileDir := t.TempDir()
	dbPath := filepath.Join(profileDir, "cookies.sqlite")

	// Simulate an open Firefox SQLite database in WAL mode.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	setupSQL := `
		PRAGMA journal_mode=WAL;
		CREATE TABLE moz_cookies (
			id INTEGER PRIMARY KEY,
			name TEXT,
			value TEXT,
			host TEXT,
			path TEXT,
			expiry INTEGER,
			isSecure INTEGER,
			isHttpOnly INTEGER
		);
	`
	if _, err := db.Exec(setupSQL); err != nil {
		t.Fatalf("setup schema: %v", err)
	}

	future := time.Now().Add(24 * time.Hour).Unix()
	past := time.Now().Add(-24 * time.Hour).Unix()

	rows := []struct {
		name, value, host, path string
		expiry                  int64
		secure, httpOnly        int
	}{
		{"aws-waf-token", "waf-root", ".zinio.com", "/", future, 1, 0},
		{"aws-waf-token", "waf-www", "www.zinio.com", "/", future, 1, 0},
		{"zwrt", "jwt-token-val", ".zinio.com", "/", future, 1, 1},
		{"expired_tok", "old", "www.zinio.com", "/", past, 1, 1},
		{"other_site", "ignore-me", "example.com", "/", future, 1, 1},
	}
	for _, r := range rows {
		if _, err := db.Exec(
			`INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			r.name, r.value, r.host, r.path, r.expiry, r.secure, r.httpOnly,
		); err != nil {
			t.Fatalf("insert cookie %s: %v", r.name, err)
		}
	}

	// Also create a sessionstore-backups/recovery.jsonlz4 with a session-only Zinio cookie.
	sessionJSON := `{"cookies":[{"host":".zinio.com","name":"zwrrt","value":"session-refresh","path":"/","secure":true,"httponly":true},{"host":"other.org","name":"nope","value":"1","path":"/"}]}`
	sessionDir := filepath.Join(profileDir, "sessionstore-backups")
	if err := os.MkdirAll(sessionDir, 0755); err != nil {
		t.Fatalf("mkdir sessionstore-backups: %v", err)
	}
	lz4File := encodeTestMozLZ4([]byte(sessionJSON))
	if err := os.WriteFile(filepath.Join(sessionDir, "recovery.jsonlz4"), lz4File, 0644); err != nil {
		t.Fatalf("write recovery.jsonlz4: %v", err)
	}

	// Read while db is still open in WAL mode.
	cookies, loadedProfile, err := loadFirefoxZinioCookies(profileDir)
	if err != nil {
		t.Fatalf("loadFirefoxZinioCookies error: %v", err)
	}
	if loadedProfile != profileDir {
		t.Errorf("expected profile %q, got %q", profileDir, loadedProfile)
	}

	got := map[string]string{}
	for _, c := range cookies {
		got[c.Name] = c.Value
	}

	if got["aws-waf-token"] != "waf-www" {
		t.Errorf("expected www.zinio.com aws-waf-token='waf-www', got %q", got["aws-waf-token"])
	}
	if got["zwrt"] != "jwt-token-val" {
		t.Errorf("expected zwrt='jwt-token-val', got %q", got["zwrt"])
	}
	if got["zwrrt"] != "session-refresh" {
		t.Errorf("expected sessionstore zwrrt='session-refresh', got %q", got["zwrrt"])
	}
	if _, exists := got["expired_tok"]; exists {
		t.Errorf("expired cookie should have been filtered out")
	}
	if _, exists := got["other_site"]; exists {
		t.Errorf("non-zinio cookie should have been filtered out")
	}
	if _, exists := got["nope"]; exists {
		t.Errorf("non-zinio sessionstore cookie should have been filtered out")
	}

	// Verify Firefox localStorage zinio_id extraction.
	lsDir := filepath.Join(profileDir, "storage", "default", "https+++www.zinio.com", "ls")
	if err := os.MkdirAll(lsDir, 0755); err != nil {
		t.Fatalf("mkdir ls dir: %v", err)
	}
	lsDB, err := sql.Open("sqlite", filepath.Join(lsDir, "data.sqlite"))
	if err != nil {
		t.Fatalf("open ls db: %v", err)
	}
	defer lsDB.Close()
	if _, err := lsDB.Exec(`CREATE TABLE data (key TEXT, compression_type INTEGER, value BLOB); INSERT INTO data VALUES ('zinio_id', 0, '"1234567890123456789"');`); err != nil {
		t.Fatalf("populate ls db: %v", err)
	}
	if uid := readFirefoxZinioUserID(profileDir); uid != "1234567890123456789" {
		t.Errorf("expected zinio_id='1234567890123456789', got %q", uid)
	}
}

func TestDecompressMozLZ4WithBackreference(t *testing.T) {
	// Construct an LZ4 block with a literal "ABCD" followed by a 6-byte match at offset 4 -> "ABCDABCDAB".
	// Token: litLen=4 (0x40) | matchLen-4=2 (0x02) = 0x42
	// Literals: "ABCD"
	// Offset (LE uint16): 4 (0x04, 0x00)
	block := []byte{0x42, 'A', 'B', 'C', 'D', 0x04, 0x00}
	want := []byte("ABCDABCDAB")

	var buf bytes.Buffer
	buf.Write(mozLZ4Magic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(want)))
	buf.Write(block)

	got, err := decompressMozLZ4(buf.Bytes())
	if err != nil {
		t.Fatalf("decompressMozLZ4 error: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", string(got), string(want))
	}
}

func TestParseProfilesINI(t *testing.T) {
	base := t.TempDir()
	ini := `
[Install4F96D1932A9F858E]
Default=abc123.default-release
Locked=1

[Profile0]
Name=default
IsRelative=1
Path=xyz999.default

[Profile1]
Name=default-release
IsRelative=1
Path=abc123.default-release
`
	if err := os.WriteFile(filepath.Join(base, "profiles.ini"), []byte(ini), 0644); err != nil {
		t.Fatalf("write profiles.ini: %v", err)
	}

	profiles := parseProfilesINI(base)
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(profiles))
	}
	if profiles[0].IsDefault {
		t.Errorf("expected Profile0 not default")
	}
	if !profiles[1].IsDefault || profiles[1].Name != "default-release" {
		t.Errorf("expected Profile1 to be default-release and marked default, got %+v", profiles[1])
	}
}

// encodeTestMozLZ4 wraps raw bytes as a single literals-only LZ4 block inside mozLz40 framing.
func encodeTestMozLZ4(raw []byte) []byte {
	var block bytes.Buffer
	n := len(raw)
	if n < 15 {
		block.WriteByte(byte(n << 4))
	} else {
		block.WriteByte(0xf0)
		rem := n - 15
		for rem >= 255 {
			block.WriteByte(255)
			rem -= 255
		}
		block.WriteByte(byte(rem))
	}
	block.Write(raw)

	var out bytes.Buffer
	out.Write(mozLZ4Magic)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(raw)))
	out.Write(block.Bytes())
	return out.Bytes()
}
