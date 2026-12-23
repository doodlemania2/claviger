// Fork-local addition — not upstream PocketBase (issue #106).
//
// NOTICE: the wire types and the value encoding in this file are ported from
// github.com/tursodatabase/libsql-client-go (libsql/internal/hrana), which is
// MIT licensed:
//
//	MIT License
//
//	Copyright (c) 2023 libSQL
//
//	Permission is hereby granted, free of charge, to any person obtaining a copy
//	of this software and associated documentation files (the "Software"), to deal
//	in the Software without restriction, including without limitation the rights
//	to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//	copies of the Software, and to permit persons to whom the Software is
//	furnished to do so, subject to the following conditions:
//
//	The above copyright notice and this permission notice shall be included in all
//	copies or substantial portions of the Software.
//
//	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//	IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//	FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//	AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//	LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//	OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//	SOFTWARE.

package libsqlhttp

import (
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// pipelineRequest is the body of POST /v2/pipeline.
type pipelineRequest struct {
	Baton    string          `json:"baton,omitempty"`
	Requests []streamRequest `json:"requests"`
}

type streamRequest struct {
	Type  string `json:"type"`
	Stmt  *stmt  `json:"stmt,omitempty"`
	Batch *batch `json:"batch,omitempty"`
}

type stmt struct {
	SQL       string     `json:"sql"`
	Args      []value    `json:"args,omitempty"`
	NamedArgs []namedArg `json:"named_args,omitempty"`
	WantRows  bool       `json:"want_rows"`
}

type namedArg struct {
	Name  string `json:"name"`
	Value value  `json:"value"`
}

// value is a Hrana value. Integers travel as decimal strings, blobs as base64.
type value struct {
	Type   string  `json:"type"`
	Value  any     `json:"value,omitempty"`
	Base64 *string `json:"base64,omitempty"`
}

type pipelineResponse struct {
	Baton   string         `json:"baton"`
	BaseURL string         `json:"base_url"`
	Results []streamResult `json:"results"`
}

type streamResult struct {
	Type     string          `json:"type"`
	Response *streamResponse `json:"response,omitempty"`
	Error    *Error          `json:"error,omitempty"`
}

type streamResponse struct {
	Type   string          `json:"type"`
	Result json.RawMessage `json:"result,omitempty"`
}

type column struct {
	Name *string `json:"name"`
	Type *string `json:"decltype"`
}

type stmtResult struct {
	Cols             []column  `json:"cols"`
	Rows             [][]value `json:"rows"`
	AffectedRowCount int64     `json:"affected_row_count"`
	LastInsertRowID  *string   `json:"last_insert_rowid"`
}

func (r *stmtResult) lastInsertID() int64 {
	if r.LastInsertRowID != nil {
		if n, err := strconv.ParseInt(*r.LastInsertRowID, 10, 64); err == nil {
			return n
		}
	}
	return 0
}

// Error is an error reported by the server, either for one statement or for
// the whole request.
type Error struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

func (e *Error) Error() string {
	return e.Message
}

const (
	// Error codes that mean "this stream is gone, nothing was executed".
	codeStreamExpired = "STREAM_EXPIRED"
	codeStreamClosed  = "STREAM_CLOSED"
)

func (e *Error) streamGone() bool {
	return e.Code == codeStreamExpired || e.Code == codeStreamClosed
}

const textTimeFormat = "2006-01-02 15:04:05.999999999-07:00"

func encodeValue(v driver.Value) (value, error) {
	switch x := v.(type) {
	case nil:
		return value{Type: "null"}, nil
	case int64:
		return value{Type: "integer", Value: strconv.FormatInt(x, 10)}, nil
	case int:
		return value{Type: "integer", Value: strconv.Itoa(x)}, nil
	case float64:
		return value{Type: "float", Value: x}, nil
	case string:
		return value{Type: "text", Value: x}, nil
	case []byte:
		b64 := base64.RawStdEncoding.EncodeToString(x)
		return value{Type: "blob", Base64: &b64}, nil
	case bool:
		if x {
			return value{Type: "integer", Value: "1"}, nil
		}
		return value{Type: "integer", Value: "0"}, nil
	case time.Time:
		return value{Type: "text", Value: x.Format(textTimeFormat)}, nil
	default:
		return value{}, fmt.Errorf("libsqlhttp: unsupported argument type %T", v)
	}
}

var timestampLayouts = []string{
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02T15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04",
	"2006-01-02T15:04",
	"2006-01-02",
}

// decodeValue converts a result value to a driver.Value. Text in a column
// declared TIMESTAMP or DATETIME is parsed to a time.Time (as the database/sql
// SQLite drivers do).
func decodeValue(v value, decltype *string) driver.Value {
	switch v.Type {
	case "null":
		return nil
	case "integer":
		s, _ := v.Value.(string)
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil
		}
		return n
	case "float":
		switch x := v.Value.(type) {
		case float64:
			return x
		case string:
			f, err := strconv.ParseFloat(x, 64)
			if err != nil {
				return nil
			}
			return f
		}
		return nil
	case "blob":
		if v.Base64 == nil {
			return nil
		}
		b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(*v.Base64, "="))
		if err != nil {
			return nil
		}
		return b
	case "text":
		s, _ := v.Value.(string)
		if decltype != nil {
			if dt := strings.ToLower(*decltype); dt == "timestamp" || dt == "datetime" {
				for _, layout := range timestampLayouts {
					if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
						return t
					}
				}
			}
		}
		return s
	}
	return v.Value
}
