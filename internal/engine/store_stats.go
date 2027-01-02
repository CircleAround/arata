package engine

import (
	"context"
	"errors"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// CodeStoreLarge は、S3 のストアの SQLite が開ける上限の半分を超えた (警告)。
const CodeStoreLarge = codes.StoreLarge

// storeLargeBytes を超えたら警告する (変数なのはテストのため)。
// 決定: 上限の半分。行を消す・設定を見直す判断に時間を残すため。増え方は利用者によって違うので、残りの日数は見積もらない。
var storeLargeBytes int64 = store.MaxDatabaseBytes / 2

// StoreStats はストアの複製を開き、SQLite の大きさの内訳を数える。ストアには何も書かない。
func StoreStats(ctx context.Context, cfg *config.Config, deps Deps) (*store.Stats, error) {
	deps.fill(cfg)
	st, err := openStore(ctx, cfg, deps, true)
	switch {
	case errors.Is(err, store.ErrLocked):
		deps.Logger.Error("store is locked by another process", "code", CodeStoreLocked, "dir", cfg.Store.String())
		return nil, &ExitError{Code: CodeStoreLocked, Exit: ExitConfig, Err: err}
	case err != nil && isStoreUnavailable(err):
		return nil, storeUnavailable(deps, cfg, err)
	case err != nil:
		return nil, storeCorrupt(deps, cfg, err)
	}
	defer st.Close()
	out, err := st.(interface {
		Stats(ctx context.Context) (*store.Stats, error)
	}).Stats(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, err
	case err != nil:
		return nil, storeCorrupt(deps, cfg, err)
	}
	return out, nil
}

func storeCorrupt(deps Deps, cfg *config.Config, err error) error {
	deps.Logger.Error("cannot read the store", "code", CodeStoreCorrupt, "dir", cfg.Store.String(), "error", err.Error())
	return &ExitError{Code: CodeStoreCorrupt, Exit: ExitConfig, Err: err}
}

// warnStoreSize は、S3 のストアが開ける上限に近づいたことを知らせる (run / evaluate / collect の始め)。大きさを読めなくても止めない。
func (e *Engine) warnStoreSize(ctx context.Context) {
	if e.cfg.Store.Scheme != "s3" {
		return // dir:// のストアには上限が無い
	}
	s, ok := e.st.(interface {
		DatabaseBytes(ctx context.Context) (int64, error)
	})
	if !ok {
		return
	}
	n, err := s.DatabaseBytes(ctx)
	if err != nil || n <= storeLargeBytes {
		return
	}
	e.log.Warn("the store is more than half of the size that arata can open; a run stops when it exceeds the limit", "code", CodeStoreLarge,
		"database_bytes", n, "limit_bytes", int64(store.MaxDatabaseBytes), "hint", "arata store stats shows what is large")
}
