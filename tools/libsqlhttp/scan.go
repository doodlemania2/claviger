// Fork-local addition — not upstream PocketBase (issue #106).

package libsqlhttp

import "strings"

// splitStatements splits an SQL script into its statements, without the
// comments and semicolons around them. It is a port of the state machine of
// SQLite's own sqlite3_complete(), which is what knows that the semicolons in
// the body of a CREATE TRIGGER ... BEGIN a; b; END do not end the statement.
//
// The server could split the script itself (the Hrana "sequence" request), but
// sqld stops at the first statement that it cannot parse after a valid one and
// reports success, so a script with a typo would be half applied in silence.
func splitStatements(sql string) []string {
	var out []string

	state := stmtStart
	start, end := -1, 0

	for i := 0; i < len(sql); {
		tok, next := scanToken(sql, i)
		if tok == tokSpace {
			i = next
			continue
		}

		if start < 0 && tok != tokSemi {
			start = i
		}

		state = stmtTransitions[state][tok]
		if state == stmtStart {
			if start >= 0 {
				out = append(out, sql[start:end])
			}
			start = -1
		}

		i, end = next, next
	}

	if start >= 0 {
		out = append(out, sql[start:end])
	}

	return out
}

type tokenKind int

const (
	tokSemi tokenKind = iota
	tokOther
	tokExplain
	tokCreate
	tokTemp
	tokTrigger
	tokEnd
	tokSpace // whitespace and comments, never changes the state
)

// The states of sqlite3_complete().
const (
	stmtStart = iota
	stmtNormal
	stmtExplain // EXPLAIN at the start
	stmtCreate  // CREATE at the start, maybe after EXPLAIN, maybe with TEMP
	stmtTrigger // inside a trigger definition
	stmtSemi    // the first semicolon of a possible ";END;"
	stmtEnd     // the END of a possible ";END;"
)

var stmtTransitions = [7][7]int{
	//               ;          other        EXPLAIN      CREATE       TEMP         TRIGGER      END
	stmtStart:   {stmtStart, stmtNormal, stmtExplain, stmtCreate, stmtNormal, stmtNormal, stmtNormal},
	stmtNormal:  {stmtStart, stmtNormal, stmtNormal, stmtNormal, stmtNormal, stmtNormal, stmtNormal},
	stmtExplain: {stmtStart, stmtExplain, stmtNormal, stmtCreate, stmtNormal, stmtNormal, stmtNormal},
	stmtCreate:  {stmtStart, stmtNormal, stmtNormal, stmtNormal, stmtCreate, stmtTrigger, stmtNormal},
	stmtTrigger: {stmtSemi, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger},
	stmtSemi:    {stmtSemi, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtEnd},
	stmtEnd:     {stmtStart, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger, stmtTrigger},
}

// scanToken returns the kind of the token at sql[i] and the index after it.
func scanToken(sql string, i int) (tokenKind, int) {
	switch ch := sql[i]; ch {
	case ';':
		return tokSemi, i + 1
	case ' ', '\t', '\n', '\r', '\f':
		return tokSpace, i + 1
	case '-', '/':
		return scanComment(sql, i)
	case '[':
		return tokOther, indexAfter(sql, i, "]")
	case '\'', '"', '`':
		// a doubled (escaped) quote reads as two literals in a row, which is the same to the caller
		return tokOther, indexAfter(sql, i+1, string(ch))
	}

	end := i
	for end < len(sql) && isIdentChar(sql[end]) {
		end++
	}
	if end == i {
		return tokOther, i + 1
	}

	return keywordKind(sql[i:end]), end
}

// scanComment reads the comment, or just the operator, at sql[i] ('-' or '/').
func scanComment(sql string, i int) (tokenKind, int) {
	switch {
	case strings.HasPrefix(sql[i:], "--"):
		return tokSpace, indexAfter(sql, i, "\n")
	case strings.HasPrefix(sql[i:], "/*"):
		return tokSpace, indexAfter(sql, i+2, "*/")
	}
	return tokOther, i + 1
}

// indexAfter returns the index after the first sep at or after from, or the
// end of sql if there is none (an unterminated literal or comment).
func indexAfter(sql string, from int, sep string) int {
	if n := strings.Index(sql[from:], sep); n >= 0 {
		return from + n + len(sep)
	}
	return len(sql)
}

func isIdentChar(c byte) bool {
	const ascii = "_$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return c >= 0x80 || strings.IndexByte(ascii, c) >= 0
}

func keywordKind(word string) tokenKind {
	switch strings.ToUpper(word) {
	case "EXPLAIN":
		return tokExplain
	case "CREATE":
		return tokCreate
	case "TEMP", "TEMPORARY":
		return tokTemp
	case "TRIGGER":
		return tokTrigger
	case "END":
		return tokEnd
	}
	return tokOther
}
