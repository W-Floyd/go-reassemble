package fsstore

import (
	"errors"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// newsSchema counts reassemble.News, in the transaction of each change, an older build's too.
// recipe_changes leaves out what changes only storage. A blob nothing is to try (TriedRaw), and
// nothing stored refers to, is a patch of pack's, or an input whose recipe is yet to come.
const newsSchema = `
CREATE TABLE IF NOT EXISTS news (id INTEGER PRIMARY KEY CHECK (id = 1), rescan INTEGER NOT NULL, tidy INTEGER NOT NULL);
INSERT OR IGNORE INTO news VALUES (1, 0, 0);
CREATE TRIGGER IF NOT EXISTS news_blob AFTER INSERT ON blobs
WHEN NOT EXISTS (SELECT 1 FROM analyzed WHERE id = NEW.id AND kind = '' AND tried = '` + reassemble.TriedRaw + `') OR EXISTS (SELECT 1 FROM recipe_inputs WHERE input = NEW.id)
BEGIN UPDATE news SET rescan = rescan + 1, tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_recipe AFTER INSERT ON recipe_changes BEGIN UPDATE news SET rescan = rescan + 1, tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_ref_insert AFTER INSERT ON refs BEGIN UPDATE news SET rescan = rescan + 1, tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_ref_update AFTER UPDATE ON refs WHEN OLD.id <> NEW.id BEGIN UPDATE news SET rescan = rescan + 1, tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_ref_delete AFTER DELETE ON refs BEGIN UPDATE news SET tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_path AFTER INSERT ON paths BEGIN UPDATE news SET rescan = rescan + 1, tidy = tidy + 1; END;
CREATE TRIGGER IF NOT EXISTS news_view_delete AFTER DELETE ON views
WHEN EXISTS (SELECT 1 FROM blobs WHERE id = OLD.of) OR EXISTS (SELECT 1 FROM recipes WHERE target = OLD.of)
BEGIN UPDATE news SET tidy = tidy + 1; END;
`

// News counts what is committed: a batch's own changes once it commits.
func (s *Store) News() (n reassemble.News, err error) {
	if s.db.noNews {
		return n, errors.ErrUnsupported
	}
	err = s.db.rd.QueryRowContext(ctx, `SELECT rescan, tidy FROM news`).Scan(&n.Rescan, &n.Tidy)
	return n, err
}
