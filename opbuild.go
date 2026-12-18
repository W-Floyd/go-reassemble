package reassemble

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// RunOp writes [off, off+n) of what op id builds from params and inputs, size bytes in all,
// outside any store: how one build runs an op that only another has (reassemble op-build).
// What it writes is not checked; its caller checks the object built from it.
func RunOp(ctx context.Context, reg *Registry, id OpID, params json.RawMessage, inputs []Input, size, off, n int64, tempDir string, w io.Writer) error {
	op, ok := reg.Op(id)
	if !ok {
		return fmt.Errorf("reassemble: no op %s", id)
	}
	sizes := make([]int64, len(inputs))
	for i, in := range inputs {
		sizes[i] = in.Size()
	}
	if err := op.Check(params, sizes, size); err != nil {
		return err
	}
	if off < 0 || n < 0 || off+n > size {
		return fmt.Errorf("reassemble: range [%d, +%d) of %d bytes", off, n, size)
	}
	env := tempEnv(tempDir)
	cw := &countingWriter{w: w}
	var err error
	switch r, ranged := op.(Ranged); {
	case off == 0 && n == size:
		err = op.Build(ctx, env, params, inputs, size, cw)
	case ranged:
		err = r.BuildRange(ctx, env, params, inputs, size, off, n, cw)
	default:
		err = op.Build(ctx, env, params, inputs, size, &windowWriter{w: cw, skip: off, n: n})
	}
	if err != nil {
		return err
	}
	if cw.n != n {
		return fmt.Errorf("reassemble: %s wrote %d of %d bytes", id, cw.n, n)
	}
	return nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n += int64(k)
	return k, err
}

// windowWriter passes on n bytes after the first skip, and takes the rest without them.
type windowWriter struct {
	w       io.Writer
	skip, n int64
}

func (c *windowWriter) Write(p []byte) (int, error) {
	all := len(p)
	d := min(c.skip, int64(len(p)))
	p, c.skip = p[d:], c.skip-d
	if k := min(c.n, int64(len(p))); k > 0 {
		if _, err := c.w.Write(p[:k]); err != nil {
			return 0, err
		}
		c.n -= k
	}
	return all, nil
}

// FileInput is f, of size bytes, as an op's input. Closing what Open and OpenRange return
// leaves f open.
func FileInput(f *os.File, size int64) Input { return fileInput{f, size} }

type fileInput struct {
	f    *os.File
	size int64
}

func (in fileInput) Size() int64                    { return in.size }
func (in fileInput) Stored() bool                   { return true }
func (in fileInput) ReaderAt() (io.ReaderAt, error) { return in.f, nil }
func (in fileInput) Open() (io.ReadCloser, error)   { return in.OpenRange(0, in.size) }

func (in fileInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("reassemble: file input: negative range [%d, +%d)", off, n)
	}
	off = min(off, in.size)
	return io.NopCloser(io.NewSectionReader(in.f, off, min(n, in.size-off))), nil
}

// tempEnv lends ops temporary files in a directory ("": the system's).
type tempEnv string

func (d tempEnv) CreateTemp() (TempFile, error) {
	f, err := os.CreateTemp(string(d), "reassemble-op-*")
	if err != nil {
		return nil, err
	}
	return tempOSFile{f}, nil
}

type tempOSFile struct{ *os.File }

func (t tempOSFile) Discard() error {
	t.Close()
	if err := os.Remove(t.Name()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
