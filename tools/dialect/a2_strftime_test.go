package dialect_test

import (
	"testing"

	"github.com/doodlemania2/claviger/tools/dialect"
)

// Security audit 2, A2-6: a format literal that contains the internal
// placeholder would get SQL text spliced into its string literal.
func TestA2StrFTimeRejectsThePlaceholderInTheFormat(t *testing.T) {
	for name, d := range map[string]dialect.Dialect{"mysql": dialect.MySQL, "mssql": dialect.MSSQL} {
		if sql, err := d.(dialect.FunctionBuilder).StrFTime("%Y @@TS@@", "[[posts.when]]", false, nil); err == nil {
			t.Errorf("%s: accepted, built %s", name, sql)
		}
	}
}
