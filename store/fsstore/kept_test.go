package fsstore

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/W-Floyd/go-reassemble/internal/sqliteuri"
)

// TestKeptStatements runs each case's steps on one connection: what a kept statement returns is what
// one prepared anew would, and kept is how many are left.
func TestKeptStatements(t *testing.T) {
	const get, put = `SELECT v FROM t WHERE k = ?`, `INSERT INTO t VALUES (?, ?)`
	type step struct {
		q    string
		args []any
		want string // a query's first value, or an error's
	}
	for _, tt := range []struct {
		name  string
		steps []step
		kept  int
	}{
		{"other arguments", []step{{put, []any{1, "a"}, ""}, {put, []any{2, "b"}, ""}, {get, []any{1}, "a"}, {get, []any{2}, "b"}, {get, []any{3}, "none"}}, 2},
		{"an argument left out is not the last one", []step{{put, []any{1, "a"}, ""}, {get, []any{1}, "a"}, {get, []any{nil}, "none"}}, 2},
		{"failed, then not", []step{{put, []any{1, "a"}, ""}, {put, []any{1, "b"}, "constraint failed: UNIQUE constraint failed: t.k (1555)"}, {put, []any{2, "c"}, ""}, {get, []any{2}, "c"}}, 2},
		{"a column added", []step{{put, []any{1, "a"}, ""}, {`SELECT count(*) FROM pragma_table_info('t')`, nil, "2"}, {`ALTER TABLE t ADD COLUMN w`, nil, ""}, {get, []any{1}, "a"}, {`SELECT count(*) FROM pragma_table_info('t')`, nil, "3"}}, 3},
		{"its table made anew", []step{{put, []any{1, "a"}, ""}, {get, []any{1}, "a"}, {`DROP TABLE t; CREATE TABLE t (v, k)`, nil, ""}, {put, []any{"b", 1}, ""}, {get, []any{1}, "b"}}, 2},
		{"a pragma", []step{{`PRAGMA busy_timeout=100`, nil, ""}, {`PRAGMA busy_timeout=200`, nil, ""}, {`PRAGMA busy_timeout=100`, nil, ""}, {`PRAGMA busy_timeout`, nil, "100"}}, 0},
		{"two in one", []step{{`INSERT INTO t VALUES (1, 'a'); INSERT INTO t VALUES (2, 'b')`, nil, ""}, {`DELETE FROM t; INSERT INTO t VALUES (3, 'c')`, nil, ""}, {`DELETE FROM t; INSERT INTO t VALUES (3, 'c')`, nil, ""}, {`SELECT group_concat(v) FROM t`, nil, "c"}}, 3},
		{"rolled back", []step{{`BEGIN`, nil, ""}, {put, []any{1, "a"}, ""}, {get, []any{1}, "a"}, {`ROLLBACK`, nil, ""}, {get, []any{1}, "none"}}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := keptOn(t)
			for i, st := range tt.steps {
				got := ""
				if st.want == "" || i == 1 && tt.name == "failed, then not" {
					if _, err := c.ExecContext(ctx, st.q, st.args...); err != nil {
						got = err.Error()
					}
				} else if err := c.QueryRowContext(ctx, st.q, st.args...).Scan(&got); err == sql.ErrNoRows {
					got = "none"
				} else if err != nil {
					t.Fatal(err)
				}
				if got != st.want {
					t.Errorf("step %d, %s: %q, want %q", i, st.q, got, st.want)
				}
			}
			if n := keptBy(t, c); n != tt.kept {
				t.Errorf("%d kept, want %d", n, tt.kept)
			}
		})
	}
}

// TestKeptWhileRead runs a query again within the rows of itself, as a walk down a tree does.
func TestKeptWhileRead(t *testing.T) {
	c := keptOn(t)
	if _, err := c.ExecContext(ctx, `INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')`); err != nil {
		t.Fatal(err)
	}
	var got string
	var walk func(depth int)
	walk = func(depth int) {
		rows, err := c.QueryContext(ctx, `SELECT v FROM t WHERE k > ? ORDER BY k`, depth)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			got += v
			if depth < 2 {
				walk(depth + 1)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	walk(0)
	if want := "abcccbbccccbccc"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if n := keptBy(t, c); n != 2 {
		t.Errorf("%d kept, want 2", n)
	}
}

func TestKeptBounded(t *testing.T) {
	c := keptOn(t)
	for i := range maxKept + 10 {
		var n int
		if err := c.QueryRowContext(ctx, fmt.Sprintf(`SELECT %d`, i)).Scan(&n); err != nil || n != i {
			t.Fatal(n, err)
		}
	}
	if n := keptBy(t, c); n != 256 {
		t.Errorf("%d kept, want 256", n)
	}
}

func keptOn(t *testing.T) *sql.Conn {
	db, err := openSQL(sqliteuri.File(filepath.Join(t.TempDir(), "t.db")) + dsnPragmas)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.ExecContext(ctx, `CREATE TABLE t (k PRIMARY KEY, v)`); err != nil {
		t.Fatal(err)
	}
	return c
}

func keptBy(t *testing.T, c *sql.Conn) (n int) {
	if err := c.Raw(func(dc any) error { n = len(dc.(*keptConn).kept); return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}
