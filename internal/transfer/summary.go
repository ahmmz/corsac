package transfer

const SkipUnchanged = "file already exists with same hash"

type Result struct {
	SourcePath      string
	DestinationPath string
	SizeBytes       int64
	HashSHA256      string
	DurationMs      int64
	Success         bool
	Error           error
	Skipped         bool
	SkipReason      string
}

type Summary struct {
	Succeeded int
	Skipped   int
	Unchanged int
	Failed    int
	TotalSize int64 // sum of SizeBytes across successful transfers
}

// Summarize tallies successes, skips, failures, and total transferred size.
func Summarize(results []*Result) Summary {
	var summary Summary
	for _, result := range results {
		switch {
		case result == nil:
			continue
		case result.Success:
			summary.Succeeded++
			summary.TotalSize += result.SizeBytes
		case result.Skipped:
			summary.Skipped++
			if result.SkipReason == SkipUnchanged {
				summary.Unchanged++
			}
		default:
			summary.Failed++
		}
	}
	return summary
}
