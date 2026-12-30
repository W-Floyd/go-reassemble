package fsstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"regexp"

	"modernc.org/sqlite" // pure Go: cgo stays confined to preflate
)

// openSQL opens dsn with each connection's statements kept prepared (keptConn): parsing them
// anew was 45% of what an ingest's writes cost, and a third of its reads.
func openSQL(dsn string) (*sql.DB, error) {
	c, err := sqlite.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(keeping{c}), nil
}

type keeping struct{ driver.Connector }

func (k keeping) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := k.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &keptConn{sqliteConn: c.(sqliteConn), kept: map[string]sqliteStmt{}}, nil
}

type sqliteConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

type sqliteStmt interface {
	driver.Stmt
	driver.StmtExecContext
	driver.StmtQueryContext
}

// maxKept bounds the statements a connection keeps; the store has fewer.
const maxKept = 256

// keptConn is a connection that keeps the statements run on it, by their text. One running is not
// in kept, so the same text run while its rows are read is prepared again.
type keptConn struct {
	sqliteConn
	kept map[string]sqliteStmt
}

func (c *keptConn) Unwrap() driver.Conn { return c.sqliteConn }

// keeps are the statements worth keeping: SQLite parses a PRAGMA anew each time it is run, and the
// schema's run once.
var keeps = regexp.MustCompile(`^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\s`)

func (c *keptConn) take(ctx context.Context, q string) (sqliteStmt, error) {
	if st := c.kept[q]; st != nil {
		delete(c.kept, q)
		return st, nil
	}
	st, err := c.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}
	return st.(sqliteStmt), nil
}

// put keeps st for the next to run q, unless it failed.
func (c *keptConn) put(q string, st sqliteStmt, failed bool) {
	if failed || c.kept == nil || c.kept[q] != nil {
		st.Close()
		return
	}
	if len(c.kept) >= maxKept {
		for old, st := range c.kept {
			delete(c.kept, old)
			st.Close()
			break
		}
	}
	c.kept[q] = st
}

func (c *keptConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if !keeps.MatchString(q) {
		return c.sqliteConn.ExecContext(ctx, q, args)
	}
	st, err := c.take(ctx, q)
	if err != nil {
		return nil, err
	}
	res, err := st.ExecContext(ctx, args)
	c.put(q, st, err != nil)
	return res, err
}

func (c *keptConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if !keeps.MatchString(q) {
		return c.sqliteConn.QueryContext(ctx, q, args)
	}
	st, err := c.take(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := st.QueryContext(ctx, args)
	if err != nil {
		c.put(q, st, true)
		return nil, err
	}
	return &keptRows{RowsColumnScanner: rows.(driver.RowsColumnScanner), c: c, q: q, st: st}, nil
}

func (c *keptConn) Close() error {
	for _, st := range c.kept {
		st.Close()
	}
	c.kept = nil
	return c.sqliteConn.Close()
}

type keptRows struct {
	driver.RowsColumnScanner
	c  *keptConn
	q  string
	st sqliteStmt // nil once closed
}

func (r *keptRows) Close() error {
	err := r.RowsColumnScanner.Close()
	if r.st != nil {
		r.c.put(r.q, r.st, err != nil)
		r.st = nil
	}
	return err
}
