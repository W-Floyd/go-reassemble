package fsstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// recipeChangesSchema numbers each object by its recipes' last change. Triggers write it, in
// the change's own transaction, an older build's too. They cannot read a recipe's op or
// analyzer, so storageOnly names in quiet the one about to be written that changes only
// storage; the write takes the name out again, and without it is only recorded needlessly.
// AUTOINCREMENT: no number is used twice, its row gone or not. Rows outlive their objects.
var recipeChangesSchema = `
CREATE TABLE IF NOT EXISTS recipe_changes (n INTEGER PRIMARY KEY AUTOINCREMENT, target BLOB NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS recipe_quiet (id BLOB PRIMARY KEY) WITHOUT ROWID;
` + recipeChangesTrigger("insert", "NEW") + recipeChangesTrigger("delete", "OLD") + recipeChangesTrigger("update", "NEW")

func recipeChangesTrigger(on, row string) string {
	return fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS recipe_changes_%[1]s AFTER %[1]s ON recipes BEGIN
  DELETE FROM recipe_changes WHERE target = %[2]s.target AND NOT EXISTS (SELECT 1 FROM recipe_quiet WHERE id = %[2]s.id);
  INSERT INTO recipe_changes (target) SELECT %[2]s.target WHERE NOT EXISTS (SELECT 1 FROM recipe_quiet WHERE id = %[2]s.id);
  DELETE FROM recipe_quiet WHERE id = %[2]s.id;
END;
`, on, row)
}

// storageOnly runs write, which puts or deletes recipe id, unrecorded if quiet.
func (s *Store) storageOnly(quiet bool, id reassemble.Hash, write func() (sql.Result, error)) (sql.Result, error) {
	if !quiet {
		return write()
	}
	if err := s.exec(`INSERT INTO recipe_quiet VALUES (?) ON CONFLICT DO NOTHING`, id[:]); err != nil {
		return nil, err
	}
	res, err := write()
	if err != nil {
		return res, err
	}
	if n, _ := res.RowsAffected(); n == 0 { // no trigger ran
		err = s.exec(`DELETE FROM recipe_quiet WHERE id = ?`, id[:])
	}
	return res, err
}

// isStorageOnly is Recipe.StorageOnly of target's recipe id, false if there is none.
func (s *Store) isStorageOnly(target, id reassemble.Hash) (bool, error) {
	var body []byte
	err := s.db.rowOf([]reassemble.Hash{target}, `SELECT body FROM recipes WHERE target = ? AND id = ?`, []any{target[:], id[:]}, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	r, err := decodeRecipe(target[:], id[:], body)
	if err != nil {
		return false, nil // unreadable, it can still be deleted
	}
	return r.StorageOnly(), nil
}

func (s *Store) RecipesChanged(ctx context.Context, after int64, limit int) ([]reassemble.Hash, int64, error) {
	if limit <= 0 {
		return nil, after, nil
	}
	var ids []reassemble.Hash
	last := after
	// Of what is committed alone: a rollback gives a batch's numbers to other changes.
	if err := scanRowsCtx(ctx, s.db.rd, `SELECT n, target FROM recipe_changes WHERE n > ? ORDER BY n LIMIT ?`, []any{after, limit}, func(rows *sql.Rows) error {
		var b []byte
		if err := rows.Scan(&last, &b); err != nil {
			return err
		}
		h, err := hashOf(b)
		ids = append(ids, h)
		return err
	}); err != nil {
		return nil, after, fmt.Errorf("fsstore: recipe changes: %w", err)
	}
	if len(ids) == 0 {
		return nil, after, nil
	}
	// A power loss drops commits not synced, and their numbers go to other changes: none is
	// given out before it is safe. With no log, a checkpoint synced it.
	if err := syncPath(filepath.Join(s.dir, "store.db-wal")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, after, err
	}
	return ids, last, nil
}
