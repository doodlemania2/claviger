// Fork-local addition — not upstream PocketBase (issue #106).

package libsqlhttp

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
)

// batch is a list of statements that the server runs in order (Hrana "batch").
type batch struct {
	Steps []batchStep `json:"steps"`
}

type batchStep struct {
	// Condition is nil for a step that always runs.
	Condition *batchCond `json:"condition,omitempty"`
	Stmt      *stmt      `json:"stmt"`
}

// batchCond with the type "ok" lets a step run only if the given one succeeded.
type batchCond struct {
	Type string `json:"type"`
	Step int    `json:"step"`
}

type batchResult struct {
	StepResults []*stmtResult `json:"step_results"`
	StepErrors  []*Error      `json:"step_errors"`
}

// run runs an SQL text of one or more statements and returns the result of the
// last one, like the other SQLite drivers do. Only a single statement can have
// arguments.
//
// Several statements go to the server in one request as a batch that stops at
// the first failure. The server parses all of them before it runs any, so a
// syntax error anywhere means that nothing ran; after another error the
// statements before it stay applied, unless a transaction is rolled back.
func (c *conn) run(ctx context.Context, query string, args []driver.NamedValue, wantRows bool) (*stmtResult, error) {
	stmts := splitStatements(query)
	if len(stmts) <= 1 {
		return c.execute(ctx, query, args, wantRows)
	}
	if len(args) > 0 {
		return nil, errors.New("libsqlhttp: several statements with arguments are not supported, run them one by one")
	}

	resp, err := c.pipeline(ctx, streamRequest{Type: "batch", Batch: newBatch(stmts, wantRows)})
	if err != nil {
		return nil, err
	}
	if resp[0].Type != "batch" {
		return nil, fmt.Errorf("libsqlhttp: unexpected response type %q", resp[0].Type)
	}

	var r batchResult
	if err := json.Unmarshal(resp[0].Result, &r); err != nil {
		return nil, fmt.Errorf("libsqlhttp: invalid batch result: %w", err)
	}

	last, err := r.last(len(stmts))

	return last, c.c.redact(err)
}

// newBatch chains the statements: each one runs only if the one before it succeeded.
func newBatch(stmts []string, wantRows bool) *batch {
	b := &batch{Steps: make([]batchStep, len(stmts))}
	for i, s := range stmts {
		b.Steps[i].Stmt = &stmt{SQL: s, WantRows: wantRows && i == len(stmts)-1}
		if i > 0 {
			b.Steps[i].Condition = &batchCond{Type: "ok", Step: i - 1}
		}
	}
	return b
}

// last returns the result of the last of the n statements, or the error that stopped them.
func (r *batchResult) last(n int) (*stmtResult, error) {
	for _, err := range r.StepErrors {
		if err != nil {
			return nil, err
		}
	}
	if len(r.StepResults) != n || r.StepResults[n-1] == nil {
		return nil, errors.New("libsqlhttp: the server did not run every statement")
	}
	return r.StepResults[n-1], nil
}

// ColumnTypeNullable reports every column as nullable, like the driver of the
// local SQLite databases (the protocol does not tell).
func (r *rows) ColumnTypeNullable(int) (nullable, ok bool) { return true, true }
