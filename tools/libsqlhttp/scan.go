// Fork-local addition — not upstream PocketBase (issue #106).

package libsqlhttp

// hasMultipleStatements reports whether sql holds more than one statement:
// a ';' outside quotes and comments that is followed by anything but
// whitespace, comments and more semicolons. It is a lexical check, not a
// parser: it is only used to pick between the Hrana "execute" request (one
// statement, with arguments, row counts) and the "sequence" request (the
// server splits and runs the statements). A trigger body (CREATE TRIGGER ...
// BEGIN a; b; END) counts as multiple, which is harmless because the server
// runs it as one statement either way.
func hasMultipleStatements(sql string) bool {
	semi := false

	for i := 0; i < len(sql); {
		ch := sql[i]

		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f':
			i++
		case ch == ';':
			semi = true
			i++
		case ch == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case ch == '/' && i+1 < len(sql) && sql[i+1] == '*':
			i += 2
			for i < len(sql) && (sql[i] != '*' || i+1 >= len(sql) || sql[i+1] != '/') {
				i++
			}
			i += 2
		default:
			if semi {
				return true
			}
			switch ch {
			case '\'', '"', '`':
				i = skipQuoted(sql, i, ch)
			case '[':
				for i < len(sql) && sql[i] != ']' {
					i++
				}
				i++
			default:
				i++
			}
		}
	}

	return false
}

// skipQuoted returns the index after the closing quote of the literal that
// starts at sql[start] (a doubled quote is an escaped quote).
func skipQuoted(sql string, start int, quote byte) int {
	i := start + 1
	for i < len(sql) {
		if sql[i] == quote {
			if i+1 < len(sql) && sql[i+1] == quote {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return i
}
