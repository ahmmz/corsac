package credential

// AttemptStatus classifies a credential attempt, keeping authentication
// rejection distinct from operational errors that may succeed on retry.
type AttemptStatus string

const (
	AttemptAccepted       AttemptStatus = "accepted"
	AttemptRejected       AttemptStatus = "rejected"
	AttemptRetryableError AttemptStatus = "retryable_error"
	AttemptTrustError     AttemptStatus = "trust_error"
	AttemptCancelled      AttemptStatus = "cancelled"
	AttemptUntested       AttemptStatus = "untested"
)
