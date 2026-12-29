package mount

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// The page that changes nothing still gives a browser what it rebuilds a file from, the
// blobs by a POST.
func TestReadOnlyParcels(t *testing.T) {
	ctx := context.Background()
	a := reassemble.New(memstore.New(), builtin.Registry())
	defer a.Close()
	d, err := a.Ingest(ctx, bytes.NewReader([]byte("hello")), reassemble.Hint{})
	if err != nil {
		t.Fatal(err)
	}
	h := (&drops{a: a}).readOnly(ctx)
	id := "/api/objects/" + d.ID.String()
	for _, c := range []struct {
		method, path string
		body         []byte
		code         int
		bytes        bool // the blob's end it
	}{
		{"GET", id + "/parcel", nil, http.StatusOK, true},
		{"GET", id + "/parcel/plan", nil, http.StatusOK, false},
		{"POST", "/api/blobs", d.ID[:], http.StatusOK, true},
		{"POST", "/api/blobs", make([]byte, 32), http.StatusNotFound, false},
		{"POST", "/api/blobs", d.ID[:31], http.StatusBadRequest, false},
		{"POST", "/api/blobs", make([]byte, 32*4097), http.StatusBadRequest, false},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, bytes.NewReader(c.body)))
		if w.Code != c.code || bytes.HasSuffix(w.Body.Bytes(), []byte("hello")) != c.bytes {
			t.Errorf("%s %s, %d bytes: %d %q, want %d", c.method, c.path, len(c.body), w.Code, w.Body, c.code)
		}
	}
}
