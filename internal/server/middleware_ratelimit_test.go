package server

import (
	"github.com/gin-gonic/gin"
	"net/http/httptest"
	"testing"
)

func TestWSRateLimitReleasesAfterRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	old := wsConnTracker
	defer func() { wsConnTracker = old }()
	wsConnTracker = NewWSConnTracker(1)
	r := gin.New()
	r.GET("/", WSRateLimitMiddleware(1), func(c *gin.Context) { c.AbortWithStatus(401) })
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 401 {
			t.Fatalf("status = %d", w.Code)
		}
	}
	if len(wsConnTracker.connections) != 0 {
		t.Fatal("slot leaked")
	}
}
