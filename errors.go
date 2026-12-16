package creduent

import "fmt"

// CreduentError represents a structured protocol error with a deterministic error code.
type CreduentError struct {
	Code    string
	Message string
}

func (e *CreduentError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Message
}

func newErr(code, msg string) error {
	return &CreduentError{Code: code, Message: msg}
}

