package browse

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// UnpackDirEnv names the directory spike/wasm/unpack/build.sh made: with it, the page offers
// to rebuild files in the browser.
const UnpackDirEnv = "REASSEMBLE_UNPACK_DIR"

// BlobsPath takes a POST of blobs' hashes, 32 bytes each, end to end, and answers with them.
const BlobsPath = "/api/blobs"

// maxBlobs is the most blobs one request asks for: the small ones are held in memory.
const maxBlobs = 4096

// registerParcel serves what a browser needs to build an object itself: its plan, the blobs
// that takes, both at once, and the modules that do the building.
func registerParcel(mux *http.ServeMux, s *server) {
	mux.HandleFunc("GET /api/objects/{id}/parcel", s.parcel(s.a.Parcel))
	mux.HandleFunc("GET /api/objects/{id}/parcel/plan", s.parcel(s.a.ParcelPlan))
	mux.HandleFunc("POST "+BlobsPath, s.blobs)
	dir := os.Getenv(UnpackDirEnv)
	if dir == "" {
		return
	}
	for _, name := range []string{"unpack.wasm", "zlib.wasm", "preflate.wasm", "wasm_exec.js", "native.js", "blobs.js", "worker.js"} {
		mux.HandleFunc("GET /unpack/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache") // asked again, and answered 304
			http.ServeFile(w, r, dir+"/"+name)
		})
	}
}

func (s *server) parcel(of func(context.Context, reassemble.Hash) (*reassemble.Parcel, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h, err := reassemble.ParseHash(r.PathValue("id"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p, err := of(r.Context(), h)
		send(w, r, p, err)
	}
}

func (s *server) blobs(w http.ResponseWriter, r *http.Request) {
	const size = len(reassemble.Hash{})
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(maxBlobs*size)))
	if err != nil || len(b) == 0 || len(b)%size != 0 {
		http.Error(w, "want 1 to "+strconv.Itoa(maxBlobs)+" hashes of 32 bytes", http.StatusBadRequest)
		return
	}
	hs := make([]reassemble.Hash, len(b)/size)
	for i := range hs {
		copy(hs[i][:], b[i*size:])
	}
	p, err := s.a.ParcelBlobs(r.Context(), hs)
	send(w, r, p, err)
}

func send(w http.ResponseWriter, r *http.Request, p *reassemble.Parcel, err error) {
	var u *reassemble.UnbuildableError
	switch {
	case errors.Is(err, reassemble.ErrLocked):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case errors.Is(err, reassemble.ErrNotFound), errors.As(err, &u):
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer p.Close()
	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Length", strconv.FormatInt(p.Size, 10))
	if r.Method != http.MethodHead {
		p.WriteTo(w) // cut short on an error, which the length tells the receiver
	}
}
