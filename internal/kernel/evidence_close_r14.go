package kernel

// closeEvidenceRows must be used on every explicit evidence-query return path.
// The caller's transaction remains uncommitted on failure; never persist an
// export event or emit a partial artifact after a driver/iteration failure.
// Close errors are converted to a stable code, not exposed as driver text.
func closeEvidenceRows(rows interface{ Close() error }, prior error) error {
	if err := rows.Close(); err != nil {
		return errStore
	}
	return prior
}

// database/sql can close automatically at EOF and surface a failure through
// Rows.Err. Sanitize that path as well as explicit Close failures.
func evidenceIterationError(err error) error {
	if err != nil {
		return errStore
	}
	return nil
}
