package transfer

import (
	"sync"
	"time"
)

type progressTracker struct {
	TotalBytes   int64
	CurrentBytes int64
	CurrentFile  string
	FilesTotal   int
	FilesCurrent int
	StartTime    time.Time
	mu           sync.Mutex
}

type Progress struct {
	CurrentFile  string
	TotalBytes   int64
	CurrentBytes int64
	FilesTotal   int
	FilesCurrent int
	Elapsed      time.Duration
	RateMiBps    float64
}

func (c *Client) beginProgress(file string) {
	c.progress.mu.Lock()
	defer c.progress.mu.Unlock()
	c.progress.CurrentFile = file
	c.progress.TotalBytes, c.progress.CurrentBytes = 0, 0
	c.progress.FilesTotal, c.progress.FilesCurrent = 1, 1
	c.progress.StartTime = time.Now()
}

func (c *Client) updateProgress(file string, bytes int64) {
	c.progress.mu.Lock()
	defer c.progress.mu.Unlock()

	c.progress.CurrentFile = file
	c.progress.CurrentBytes += bytes
}

func (c *Client) GetProgress() Progress {
	c.progress.mu.Lock()
	defer c.progress.mu.Unlock()

	var elapsed time.Duration
	if !c.progress.StartTime.IsZero() {
		elapsed = time.Since(c.progress.StartTime)
	}
	var rate float64
	if elapsed.Seconds() > 0 {
		rate = float64(c.progress.CurrentBytes) / elapsed.Seconds() / 1024 / 1024 // MiB/s
	}

	return Progress{
		CurrentFile:  c.progress.CurrentFile,
		TotalBytes:   c.progress.TotalBytes,
		CurrentBytes: c.progress.CurrentBytes,
		FilesTotal:   c.progress.FilesTotal,
		FilesCurrent: c.progress.FilesCurrent,
		Elapsed:      elapsed,
		RateMiBps:    rate,
	}
}
