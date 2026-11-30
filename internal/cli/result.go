package cli

import (
	"errors"
	"fmt"

	"mdsig.dev/mdsig"
)

// --- results of SignDocument and TimestampDocument

// CLI_SPEC 4: invalid input is a usage error, a refusal is a failure; any other error gets the caller's code
func signErr(err error, other int) error {
	var ve *mdsig.ValueError
	var se *mdsig.SignError
	switch {
	case errors.As(err, &ve):
		return exitf(exitUsage, "%s", localize(ve.Msg))
	case errors.As(err, &se):
		return exitf(exitFail, "%s", localize(se.Msg))
	}
	return exitf(other, "%s", localize(err.Error()))
}

func writeDocument(file, text string, toStdout bool) error {
	if toStdout {
		if _, err := fmt.Fprint(stdout, text); err != nil {
			return ioErr(err)
		}
		return nil
	}
	if err := writeAtomic(file, []byte(text)); err != nil {
		return ioErr(err)
	}
	return nil
}
