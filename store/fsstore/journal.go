package fsstore

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// journalsDir holds journals, apart from tmp: they must outlast the process.
const journalsDir = "resume"

// journalTTL is how long a journal no process uses is kept: its analysis was not tried again.
const journalTTL = 7 * 24 * time.Hour

// Journal opens key's journal, locked to this use: nil if another holds it. A record is a
// uvarint length, its bytes and their CRC-32; reading stops at the first that is not whole.
func (s *Store) Journal(key string) (reassemble.Journal, error) {
	if s.db.ro {
		return nil, nil
	}
	if key == "" || len(key) > 200 {
		return nil, fmt.Errorf("fsstore: journal key %q", key)
	}
	for _, c := range key {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_') || key[0] == '.' {
			return nil, fmt.Errorf("fsstore: journal key %q", key)
		}
	}
	dir := filepath.Join(s.dir, journalsDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, key), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if held, err := tryLock(f); err != nil || held {
		f.Close()
		return nil, err
	}
	return &journal{f: f, r: bufio.NewReader(f)}, nil
}

type journal struct {
	f    *os.File
	r    *bufio.Reader // nil once writing
	ends []int64       // where each record read ends
	end  bool          // read to the last whole record
}

func (j *journal) at() int64 {
	if len(j.ends) == 0 {
		return 0
	}
	return j.ends[len(j.ends)-1]
}

func (j *journal) Next() ([]byte, error) {
	if j.r == nil || j.end {
		return nil, io.EOF
	}
	n, err := binary.ReadUvarint(j.r)
	if err != nil || n > 1<<30 {
		j.end = true
		return nil, io.EOF
	}
	rec := make([]byte, n+4)
	if _, err := io.ReadFull(j.r, rec); err != nil || crc32.ChecksumIEEE(rec[:n]) != binary.LittleEndian.Uint32(rec[n:]) {
		j.end = true
		return nil, io.EOF
	}
	j.ends = append(j.ends, j.at()+int64(binary.PutUvarint(make([]byte, binary.MaxVarintLen64), n))+int64(n)+4)
	return rec[:n], nil
}

func (j *journal) Keep(n int) error {
	if n > len(j.ends) {
		return errors.New("fsstore: keeping journal records not read")
	}
	j.ends = j.ends[:n]
	return j.write()
}

// write ends reading: what follows the records kept goes, and appends follow them.
func (j *journal) write() error {
	j.r, j.end = nil, true
	if err := j.f.Truncate(j.at()); err != nil {
		return err
	}
	_, err := j.f.Seek(j.at(), io.SeekStart)
	return err
}

func (j *journal) Append(rec []byte) error {
	if j.r != nil {
		if err := j.write(); err != nil {
			return err
		}
	}
	b := binary.AppendUvarint(make([]byte, 0, len(rec)+binary.MaxVarintLen64+4), uint64(len(rec)))
	b = append(b, rec...)
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(rec))
	if _, err := j.f.Write(b); err != nil {
		return err
	}
	j.ends = append(j.ends, j.at()+int64(len(b)))
	return nil
}

func (j *journal) Close() error { return j.f.Close() }

func (j *journal) Remove() error {
	return errors.Join(os.Remove(j.f.Name()), j.f.Close())
}

// removeStaleJournals removes the journals no process holds that went unwritten past
// journalTTL.
func removeStaleJournals(dir string) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range es {
		p := filepath.Join(dir, e.Name())
		if fi, err := e.Info(); err != nil || !fi.Mode().IsRegular() || time.Since(fi.ModTime()) < journalTTL {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		if held, err := tryLock(f); err == nil && !held {
			os.Remove(p)
		}
		f.Close()
	}
}
