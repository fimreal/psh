package auth

import (
	"fmt"
	"testing"
)

func TestLoginLimiterFailuresCaptchaAndSuccess(t *testing.T) {
	limiter := NewLoginLimiter(3, 15)
	defer limiter.Close()
	if limiter.RecordFailure("ip") {
		t.Fatal("locked too early")
	}
	if limiter.RecordFailure("ip") {
		t.Fatal("locked too early")
	}
	if !limiter.RequiresCaptcha("ip") {
		t.Fatal("captcha not required")
	}
	if !limiter.RecordFailure("ip") || !limiter.IsLocked("ip") {
		t.Fatal("third failure did not lock")
	}
	limiter.RecordSuccess("ip")
	if limiter.IsLocked("ip") || limiter.GetRemainingAttempts("ip") != 3 {
		t.Fatal("success did not reset limiter")
	}
}

func TestCaptchaVerification(t *testing.T) {
	limiter := NewLoginLimiter(5, 15)
	defer limiter.Close()
	limiter.RecordFailure("ip")
	limiter.RecordFailure("ip")
	key, question := limiter.GenerateCaptcha("ip")
	var a, b int
	if _, err := fmt.Sscanf(question, "What is %d + %d?", &a, &b); err != nil {
		t.Fatal(err)
	}
	if !limiter.VerifyCaptcha("ip", key, a+b) {
		t.Fatal("valid answer rejected")
	}
	if limiter.VerifyCaptcha("ip", key, a+b) {
		t.Fatal("captcha reused")
	}
}
