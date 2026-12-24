package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// TXQuerier wraps sqlc queries in one database transaction.
type TXQuerier struct {
	Querier
	db *sql.DB
}

func NewTXQuerier(db *sql.DB) *TXQuerier {
	return &TXQuerier{Querier: New(db), db: db}
}

func (t *TXQuerier) InTransaction(ctx context.Context, action func(context.Context, Querier) error) error {
	tx, err := t.db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return fmt.Errorf("hosted: begin transaction: %w", err)
	}
	txQuerier := New(tx)
	if err := action(ctx, txQuerier); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("hosted: rollback: %w", rollbackErr))
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("hosted: commit transaction: %w", err)
	}
	return nil
}
