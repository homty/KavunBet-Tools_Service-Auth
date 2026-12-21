package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kavunbet-tools/auth-service/internal/config"
	"kavunbet-tools/auth-service/internal/database"
	"kavunbet-tools/auth-service/internal/handler"
	"kavunbet-tools/auth-service/internal/repository"
	"kavunbet-tools/auth-service/internal/service"

	"github.com/go-chi/chi/v5"
)

func main() {
	//Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	cfg.JWTPrivateKey, err = config.LoadEd25519PrivateKey(cfg.JWTPrivateKeyFile)
	if err != nil {
		log.Fatalf("Failed to load JWT signing key: %v", err)
	}

	//Connect to PostgreSQL pool
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("Failed to connect to database pool: %v", err)
	}
	defer pool.Close()
	log.Println("Successfully connected to PostgreSQL database!")

	//Initialize layers (Dependency Injection)
	userRepo := repository.NewUserRepository(pool)
	authSvc := service.NewAuthService(userRepo, cfg)
	authHandler := handler.NewAuthHandler(authSvc)

	router := chi.NewRouter()
	authHandler.RegisterRoutes(router, os.Getenv("ALLOW_REGISTRATION") == "true")

	serverAddress := fmt.Sprintf(":%s", cfg.HTTPPort)
	httpServer := &http.Server{
		Addr:              serverAddress,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	serverErrors := make(chan error, 1)
	go func() {
		log.Printf("Auth HTTP server is running on http://localhost%s", serverAddress)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- fmt.Errorf("HTTP server stopped unexpectedly: %w", err)
		}
	}()

	shutdownSignal, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	select {
	case <-shutdownSignal.Done():
		log.Println("Shutdown signal received")
	case err := <-serverErrors:
		log.Printf("Server error: %v", err)
	}

	stopSignals()
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()

	if err := httpServer.Shutdown(shutdownContext); err != nil {
		log.Printf("HTTP graceful shutdown failed: %v", err)
		if closeErr := httpServer.Close(); closeErr != nil {
			log.Printf("HTTP forced shutdown failed: %v", closeErr)
		}
	}

	log.Println("Auth service stopped")
}
