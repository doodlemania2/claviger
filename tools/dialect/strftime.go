package dialect

import (
	"fmt"
	"strings"
)

// fillStrFTime puts the time value expression into a translated strftime format.
// A format (it is caller text and ends up in string literals of sql) that holds
// the placeholder itself is refused: the replacement would put sql, quotes
// included, inside that literal.
func fillStrFTime(format, sql, ts string) (string, error) {
	const placeholder = "@@TS@@"

	if strings.Contains(format, placeholder) {
		return "", fmt.Errorf("the strftime format %q is not supported", format)
	}

	return strings.ReplaceAll(sql, placeholder, ts), nil
}
