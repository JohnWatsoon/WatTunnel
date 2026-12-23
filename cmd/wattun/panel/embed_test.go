package panel

import (
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"
)

// The dev server reads web/ from disk; a release serves the embedded copy. Every file of it must arrive with a type the
// browser accepts (a module with the wrong one does not run, and nosniff forbids guessing).
func TestEveryEmbeddedFileIsServed(t *testing.T) {
	want := map[string]string{"js": "javascript", "css": "text/css", "woff2": "font/woff2", "html": "text/html"}
	s, _ := newTestServer(t, "")
	n := 0
	fs.WalkDir(webFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "web/index.html" {
			return err
		}
		n++
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/"+testPath+"/"+strings.TrimPrefix(p, "web/"), nil))
		typ := want[p[strings.LastIndex(p, ".")+1:]]
		if w.Code != 200 || typ == "" || !strings.Contains(w.Header().Get("Content-Type"), typ) || w.Body.Len() == 0 {
			t.Errorf("%s: %d %q, %d bytes", p, w.Code, w.Header().Get("Content-Type"), w.Body.Len())
		}
		return nil
	})
	if n < 18 {
		t.Errorf("only %d embedded files", n)
	}
}
