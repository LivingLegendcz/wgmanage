package api

import "time"

// ResetLogSamplers gives a test fresh log budgets, independent of the
// requests earlier tests made in the same window.
func ResetLogSamplers() {
	requestLogs = &logSampler{window: requestLogWindow, burst: requestLogBurst, now: time.Now}
	securityLogs = newSourceSampler(requestLogWindow, securityLogPerSource, securityLogBurst)
}
