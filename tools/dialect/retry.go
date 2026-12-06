package dialect

import "errors"

// SQLState returns the SQLSTATE code of a driver error (pgx), or "" when err
// carries none. The check goes through the SQLState method of the driver
// error, so this package needs no driver. The code names the failure class and
// never carries row data, so it is safe to log.
func SQLState(err error) string {
	var se interface{ SQLState() string }
	if err != nil && errors.As(err, &se) {
		return se.SQLState()
	}
	return ""
}

// Retries: PostgreSQL aborts a transaction on a deadlock (40P01) or a
// serialization failure (40001) and expects the client to run it again, as
// CockroachDB does for 40001 (#177).
func (d postgresDialect) Retries() bool { return true }

// IsRetryable is SQLSTATE 40001 (serialization_failure, raised by
// CockroachDB for conflicting transactions and for "restart transaction", and
// by PostgreSQL under REPEATABLE READ/SERIALIZABLE) or, on PostgreSQL,
// 40P01 (deadlock_detected).
func (d postgresDialect) IsRetryable(err error) bool {
	switch SQLState(err) {
	case "40001":
		return true
	case "40P01":
		return !d.crdb
	}
	return false
}
