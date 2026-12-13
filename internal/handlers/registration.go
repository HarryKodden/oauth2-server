package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"oauth2-server/internal/attestation"
	"oauth2-server/internal/store"
	"oauth2-server/pkg/config"
	"strings"

	"github.com/sirupsen/logrus"
)

// RegistrationHandler manages dynamic client registration
type RegistrationHandler struct {
	storage            *store.CustomStorage
	secretManager      *store.SecretManager
	trustAnchorHandler *TrustAnchorHandler
	attestationManager *attestation.VerifierManager
	config             *config.Config
	log                *logrus.Logger
}

// NewRegistrationHandler creates a new registration handler
func NewRegistrationHandler(storage *store.CustomStorage, secretManager *store.SecretManager, trustAnchorHandler *TrustAnchorHandler, attestationManager *attestation.VerifierManager, config *config.Config, log *logrus.Logger) *RegistrationHandler {
	return &RegistrationHandler{
		storage:            storage,
		secretManager:      secretManager,
		trustAnchorHandler: trustAnchorHandler,
		attestationManager: attestationManager,
		config:             config,
		log:                log,
	}
}

// Helper function to generate a random string
func generateRandomString(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes)[:length], nil
}

// Helper function to split a scope string into an array
func splitScope(scope string) []string {
	// In a real implementation, you would use a proper tokenizer
	// that handles quoted strings, etc.
	return strings.Fields(scope)
}

// Helper function to check if a slice contains a string
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// resolveTrustAnchors validates that trust anchor names can be resolved to existing files
func (h *RegistrationHandler) resolveTrustAnchors(ctx context.Context, attestationConfig *config.ClientAttestationConfig) error {
	if h.trustAnchorHandler == nil {
		return fmt.Errorf("trust anchor handler not available")
	}

	for _, name := range attestationConfig.TrustAnchors {
		_, err := h.trustAnchorHandler.ResolvePath(ctx, name)
		if err != nil {
			return fmt.Errorf("trust anchor not found: %s", name)
		}
	}

	// Trust anchors remain as names, not paths
	return nil
}

// GetClientSecret retrieves the original unhashed client secret for a given client ID
func GetClientSecret(ctx context.Context, clientID string, storage store.Storage, secretManager *store.SecretManager) (string, bool) {
	encryptedSecret, err := storage.GetClientSecret(ctx, clientID)
	if err != nil {
		return "", false
	}

	decryptedSecret, err := secretManager.DecryptSecret(encryptedSecret)
	if err != nil {
		return "", false
	}

	return decryptedSecret, true
}

// GetClientAttestationConfig retrieves the attestation config for a given client ID
func GetClientAttestationConfig(ctx context.Context, clientID string, storage store.Storage) (*config.ClientAttestationConfig, bool) {
	config, err := storage.GetAttestationConfig(ctx, clientID)
	if err != nil {
		return nil, false
	}
	return config, true
}
