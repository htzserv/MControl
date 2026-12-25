package api

import (
	"archive/zip"
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/htzserv/MControl/internal/db"
)

func TestInspectEncryptedUpload(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h := New(store, "0")

	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	for _, n := range []string{"tls.crt", "tls.key"} {
		f, _ := zw.Create(n)
		_, _ = f.Write([]byte("x"))
	}
	_ = zw.Close()
	sealed, err := sealBackup(z.Bytes(), "a long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	for pass, wantOK := range map[string]bool{"a long passphrase": true, "bad passphrase": false, "": false} {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("passphrase", pass)
		f, _ := mw.CreateFormFile("file", "a.mcbak")
		_, _ = f.Write(sealed)
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/api/backup/inspect", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		h.handleInspectBackup(rec, req)
		if got := rec.Code == 200; got != wantOK {
			t.Errorf("pass %q: status %d %s", pass, rec.Code, rec.Body.String())
		}
		if !wantOK && !strings.Contains(rec.Body.String(), "need_passphrase") {
			t.Errorf("pass %q: missing need_passphrase", pass)
		}
	}
}
