package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

type providerHealthProxyChecker interface {
	Check(ctx context.Context, address string) bool
}

type providerHealthLogState struct {
	healthy bool
	reason  string
}

var providerHealthFamilies = map[string]bool{
	auth.FamilyClaude: true,
	auth.FamilyGPT:    true,
	auth.FamilyGemini: true,
}

func newProviderHealthProxyChecker() providerHealthProxyChecker {
	return proxyutil.NewProxyHealthChecker(proxyutil.ProxyHealthCheckerOptions{})
}

func (s *Server) providerHealthAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		logging.SkipGinRequestLogging(c)
		c.Header("Cache-Control", "no-store")
		if s == nil || s.accessManager == nil {
			abortProviderHealth(c, sdkaccess.NewNoCredentialsError())
			return
		}
		result, errAuth := s.accessManager.Authenticate(c.Request.Context(), c.Request)
		if errAuth != nil {
			abortProviderHealth(c, errAuth)
			return
		}
		if result == nil {
			abortProviderHealth(c, sdkaccess.NewNoCredentialsError())
			return
		}
		c.Set("userApiKey", result.Principal)
		c.Set("accessProvider", result.Provider)
		if len(result.Metadata) > 0 {
			c.Set("accessMetadata", result.Metadata)
		}
		c.Next()
	}
}

func abortProviderHealth(c *gin.Context, authErr *sdkaccess.AuthError) {
	if authErr == nil {
		authErr = sdkaccess.NewNoCredentialsError()
	}
	status := authErr.HTTPStatusCode()
	message := strings.TrimSpace(authErr.Message)
	if message == "" {
		message = authErr.Error()
	}
	abortProviderHealthStatus(c, status, message)
}

func abortProviderHealthStatus(c *gin.Context, status int, message string) {
	if c.Request.Method == http.MethodHead {
		c.AbortWithStatus(status)
		return
	}
	c.AbortWithStatusJSON(status, gin.H{"error": message})
}

func (s *Server) providerHealth(c *gin.Context) {
	logging.SkipGinRequestLogging(c)
	c.Header("Cache-Control", "no-store")
	family := c.Param("provider")
	if !providerHealthFamilies[family] {
		abortProviderHealthStatus(c, http.StatusNotFound, "not found")
		return
	}
	health := s.evaluateProviderHealth(c.Request.Context(), family)
	// A caller that left early ends its proxy wait; that says nothing about the proxy.
	if c.Request.Context().Err() == nil {
		s.recordProviderHealthChange(family, health)
	}
	status := http.StatusOK
	if !health.Healthy {
		status = http.StatusServiceUnavailable
	}
	if c.Request.Method == http.MethodHead {
		c.Header("Content-Type", "application/json; charset=utf-8")
		c.Status(status)
		c.Abort()
		return
	}
	c.JSON(status, gin.H{
		"provider":         family,
		"healthy":          health.Healthy,
		"reason":           health.Reason,
		"record_not_saved": health.RecordNotSaved,
	})
}

func (s *Server) evaluateProviderHealth(ctx context.Context, family string) auth.FamilyHealth {
	now := time.Now()
	if s.healthNow != nil {
		now = s.healthNow()
	}
	var manager *auth.Manager
	if s.handlers != nil {
		manager = s.handlers.AuthManager
	}
	probe := s.healthProxyChecker
	if probe == nil {
		probe = newProviderHealthProxyChecker()
	}
	return manager.FamilyHealth(ctx, family, now, s.getConfig(), probe)
}

func (s *Server) recordProviderHealthChange(family string, health auth.FamilyHealth) {
	if s == nil {
		return
	}
	current := providerHealthLogState{healthy: health.Healthy, reason: health.Reason}
	s.healthLogMu.Lock()
	if s.healthLogSeen == nil {
		s.healthLogSeen = make(map[string]providerHealthLogState)
	}
	previous, seen := s.healthLogSeen[family]
	s.healthLogSeen[family] = current
	s.healthLogMu.Unlock()
	if seen && previous == current {
		return
	}
	if !seen && current.healthy {
		return
	}
	reason := health.Reason
	if current.healthy {
		reason = "ok"
	}
	log.WithFields(log.Fields{"provider": family, "reason": reason}).Infof("provider health changed: %s healthy=%t reason=%s", family, current.healthy, reason)
}
