package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// 見張りの一覧 (ADR 0166): ストアの隣のファイルを読む口と、前に読めた内容の表 (watchlist_rows。schema 18)。
//
// 決定:
//   - 読むのは、ストアの場所の直下からの相対だけ。手元のストアは os.Root で開き、リンクでディレクトリの外へ出る書き方も読まない
//   - 誤りの文に、ファイルの中身を入れない
//   - 表は丸ごと置き換える。版は meta に持ち、「1 度も読めていない」と「読めた一覧が空」を分ける
type WatchRow struct {
	ID, Body string
	Expires  time.Time
}

const metaWatchlistVersion = "watchlist_version"

func contentVersion(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:12]
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrObjectTooLarge
	}
	return b, nil
}

// readBeside は dir の下の rel を読む。
func readBeside(dir, rel string, max int64) ([]byte, string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", fmt.Errorf("store: %w", err)
	}
	defer root.Close()
	// 先に種類を見る (名前付きパイプなどを開いて止まらない)
	fi, err := root.Stat(rel)
	if err != nil {
		return nil, "", fmt.Errorf("store: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("store: %s is not a regular file", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, "", fmt.Errorf("store: %w", err)
	}
	defer f.Close()
	b, err := readLimited(f, max)
	if err != nil {
		return nil, "", fmt.Errorf("store: %s: %w", rel, err)
	}
	return b, contentVersion(b), nil
}

// ReadFile は Store の説明のとおり。
func (s *Dir) ReadFile(_ context.Context, rel string, max int64) ([]byte, string, error) {
	return readBeside(s.dir, rel, max)
}

// ReadFile は、写しではなく元のストアの隣を読む (写しにはファイルを写していない)。
func (s *Scratch) ReadFile(_ context.Context, rel string, max int64) ([]byte, string, error) {
	return readBeside(s.origin, rel, max)
}

// ReadFile は S3 のストアの接頭辞の下を 1 回の GetObject で読む (ストアの読み書きと同じ権限。作業用の複製には置かないので、Commit は書き戻さない)。
func (s *S3) ReadFile(ctx context.Context, rel string, max int64) ([]byte, string, error) {
	key := s.loc.Key(rel)
	out, err := s.api.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.loc.Bucket, Key: &key})
	if err != nil {
		if HTTPStatus(err) == http.StatusNotFound {
			return nil, "", fmt.Errorf("store: %s: %w", s.loc.URL(rel), fs.ErrNotExist)
		}
		return nil, "", unavailable(ctx, "get", key, err)
	}
	defer out.Body.Close()
	b, err := readLimited(out.Body, max)
	if errors.Is(err, ErrObjectTooLarge) {
		return nil, "", fmt.Errorf("%w: %s", err, key)
	}
	if err != nil {
		return nil, "", unavailable(ctx, "get", key, err)
	}
	if v := aws.ToString(out.VersionId); v != "" && v != "null" {
		return b, v, nil
	}
	return b, contentVersion(b), nil
}

// WatchRows は Store の説明のとおり。
func (s *Dir) WatchRows(ctx context.Context) ([]WatchRow, string, bool, error) {
	var version string
	switch err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaWatchlistVersion).Scan(&version); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, "", false, nil
	case err != nil:
		return nil, "", false, wrap(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, body, expires FROM watchlist_rows ORDER BY id`)
	if err != nil {
		return nil, "", false, wrap(err)
	}
	defer rows.Close()
	var out []WatchRow
	for rows.Next() {
		var r WatchRow
		var at int64
		if err := rows.Scan(&r.ID, &r.Body, &at); err != nil {
			return nil, "", false, wrap(err)
		}
		r.Expires = time.Unix(at, 0).UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, "", false, wrap(err)
	}
	return out, version, true, nil
}

// PutWatchRows は Store の説明のとおり。
func (s *Dir) PutWatchRows(ctx context.Context, rows []WatchRow, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM watchlist_rows`); err != nil {
		return wrap(err)
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO watchlist_rows(id, body, expires) VALUES (?, ?, ?)`, r.ID, r.Body, r.Expires.Unix()); err != nil {
			return wrap(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, metaWatchlistVersion, version); err != nil {
		return wrap(err)
	}
	return wrap(tx.Commit())
}

// ExpireWatchRows は Store の説明のとおり。
func (s *Dir) ExpireWatchRows(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM watchlist_rows WHERE expires <= ?`, before.Unix())
	return wrap(err)
}
