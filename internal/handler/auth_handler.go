package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"kavunbet-tools/auth-service/internal/domain"
	"kavunbet-tools/auth-service/internal/repository"
	"kavunbet-tools/auth-service/internal/service"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

type AuthHandler struct {
	authService service.AuthService
	ready       func(context.Context) error
}

const maxRequestBodyBytes int64 = 4 << 10

func NewAuthHandler(authService service.AuthService, ready func(context.Context) error) *AuthHandler {
	return &AuthHandler{
		authService: authService, ready: ready,
	}
}

// Setup APIs
func (handler *AuthHandler) RegisterRoutes(route chi.Router) {
	route.Use(middleware.RequestID)
	route.Use(accessLog)
	route.Use(middleware.Recoverer)

	route.Get("/health", handler.HealthCheck)
	route.Head("/health", handler.HealthCheck)
	route.Get("/ready", handler.Readiness)
	route.Head("/ready", handler.Readiness)

	route.Route("/api/v1/auth", func(route chi.Router) {
		route.Post("/register", handler.Register)
		route.Post("/login", handler.Login)
		route.Get("/me", handler.GetProfile)
	})
}

// POST /auth/register
func (handler *AuthHandler) Register(write http.ResponseWriter, request *http.Request) {
	token, ok := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
	if !ok {
		respondWithError(write, 401, "UNAUTHORIZED", "Bearer token required")
		return
	}
	claims, err := handler.authService.ValidateToken(token)
	if err != nil {
		respondWithError(write, 401, "UNAUTHORIZED", "Invalid token")
		return
	}
	actorID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || actorID <= 0 {
		respondWithError(write, 401, "UNAUTHORIZED", "Invalid subject")
		return
	}
	if claims.Role != "sys_admin" && claims.Role != "owner" {
		respondWithError(write, 403, "FORBIDDEN", "Registration forbidden")
		return
	}
	var req domain.RegisterRequest
	if err := decodeJSONBody(write, request, &req); err != nil {
		respondWithError(write, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON payload")
		return
	}

	response, err := handler.authService.Register(request.Context(), actorID, req)
	if err != nil {
		if errors.Is(err, repository.ErrForbidden) {
			respondWithError(write, 403, "FORBIDDEN", "Registration forbidden")
			return
		}
		if errors.Is(err, repository.ErrTeam) {
			respondWithError(write, 400, "INVALID_TEAM", err.Error())
			return
		}
		if errors.Is(err, service.ErrUsernameRequired) {
			respondWithError(write, http.StatusBadRequest, "USERNAME_REQUIRED", err.Error())
			return
		} else if errors.Is(err, service.ErrUsernameTooShort) {
			respondWithError(write, http.StatusBadRequest, "USERNAME_TOO_SHORT", err.Error())
			return
		} else if errors.Is(err, service.ErrUsernameTooLong) {
			respondWithError(write, http.StatusBadRequest, "USERNAME_TOO_LONG", err.Error())
			return
		} else if errors.Is(err, service.ErrPasswordTooShort) {
			respondWithError(write, http.StatusBadRequest, "PASSWORD_TOO_SHORT", err.Error())
			return
		} else if errors.Is(err, repository.ErrDuplicateUsername) {
			respondWithError(write, http.StatusConflict, "USERNAME_ALREADY_EXISTS", "Username is already taken")
			return
		} else {
			respondWithError(write, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to register user")
			return
		}
	}

	respondWithJSON(write, http.StatusCreated, response)
}

// POST /auth/login
func (handler *AuthHandler) Login(write http.ResponseWriter, request *http.Request) {
	write.Header().Set("Cache-Control", "no-store")
	var req domain.LoginRequest
	if err := decodeJSONBody(write, request, &req); err != nil {
		respondWithError(write, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON payload")
		return
	}

	resp, err := handler.authService.Login(request.Context(), req)
	if err != nil {
		if errors.Is(err, service.ErrInvalidCredentials) {
			respondWithError(write, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password")
			return
		}
		respondWithError(write, http.StatusInternalServerError, "INTERNAL_ERROR", "Login failed")
		return
	}

	respondWithJSON(write, http.StatusOK, resp)
}

func decodeJSONBody(write http.ResponseWriter, request *http.Request, destination interface{}) error {
	request.Body = http.MaxBytesReader(write, request.Body, maxRequestBodyBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}

	return nil
}

// GET auth/me
func (handler *AuthHandler) GetProfile(write http.ResponseWriter, request *http.Request) {
	write.Header().Set("Cache-Control", "no-store")
	values := request.Header.Values("Authorization")
	if len(values) != 1 {
		bearerUnauthorized(write, "Expected one Authorization header")
		return
	}

	scheme, token, _ := strings.Cut(values[0], " ")
	token = strings.TrimLeft(token, " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " ,\t") {
		bearerUnauthorized(write, "Invalid Authorization header format")
		return
	}
	claims, err := handler.authService.ValidateToken(token)
	if err != nil {
		bearerUnauthorized(write, "Invalid or expired token")
		return
	}

	respondWithJSON(write, http.StatusOK, map[string]interface{}{
		"user_id": claims.Subject,
		"role":    claims.Role,
	})
}

func bearerUnauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	respondWithError(w, http.StatusUnauthorized, "UNAUTHORIZED", message)
}

// Log matched route patterns only. Raw URLs can contain private query parameters.
var requests = slog.New(slog.NewJSONHandler(os.Stdout, nil))

func accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		out := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		out.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(out, r)
		status := out.Status()
		if status == 0 {
			status = http.StatusOK
		}
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		} else if status >= 400 {
			level = slog.LevelWarn
		}
		requests.Log(r.Context(), level, "auth request", "request_id", middleware.GetReqID(r.Context()),
			"method", r.Method, "route", chi.RouteContext(r.Context()).RoutePattern(),
			"status", status, "duration_ms", time.Since(start).Milliseconds())
	})
}

func (handler *AuthHandler) Readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if handler.ready == nil || handler.ready(ctx) != nil {
		respondWithError(w, http.StatusServiceUnavailable, "NOT_READY", "Auth is not ready")
		return
	}
	respondWithJSON(w, http.StatusOK, map[string]string{"status": "READY"})
}

// GET /health
func (handler *AuthHandler) HealthCheck(write http.ResponseWriter, _ *http.Request) {
	respondWithJSON(write, http.StatusOK, map[string]string{
		"status": "UP",
	})
}

// Send JSON response
func respondWithJSON(write http.ResponseWriter, statusCode int, payload interface{}) {
	write.Header().Set("Content-Type", "application/json")
	write.WriteHeader(statusCode)
	_ = json.NewEncoder(write).Encode(payload)
}

// Structured error response
func respondWithError(w http.ResponseWriter, statusCode int, code string, message string) {
	respondWithJSON(w, statusCode, map[string]interface{}{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
