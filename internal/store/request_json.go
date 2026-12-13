package store

import (
	"encoding/json"
	"fmt"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/handler/rfc8693"
)

func unmarshalJSONObject(data []byte) (map[string]interface{}, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func takeMapString(raw map[string]interface{}, key string) string {
	value, ok := raw[key].(string)
	if !ok {
		return ""
	}
	delete(raw, key)
	return value
}

func takeUserCodeState(raw map[string]interface{}) fosite.UserCodeState {
	ucs, ok := raw["user_code_state"].(float64)
	if !ok {
		return 0
	}
	delete(raw, "user_code_state")
	return fosite.UserCodeState(int16(ucs))
}

func deleteMapKeyIfPresent(raw map[string]interface{}, key string) {
	if clientData, exists := raw[key]; exists && clientData != nil {
		delete(raw, key)
	}
}

func takeOpenIDSession(raw map[string]interface{}) (*openid.DefaultSession, error) {
	sessionData, exists := raw["session"]
	if !exists || sessionData == nil {
		return nil, nil
	}
	sessionBytes, err := json.Marshal(sessionData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal session data: %w", err)
	}
	var session openid.DefaultSession
	if err := json.Unmarshal(sessionBytes, &session); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}
	delete(raw, "session")
	return &session, nil
}

func (r *DeviceRequestWithClientID) unmarshalDeviceRequestBody(raw map[string]interface{}, userCodeState fosite.UserCodeState, session *openid.DefaultSession) error {
	modifiedData, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	r.DeviceRequest = &fosite.DeviceRequest{}
	if err := json.Unmarshal(modifiedData, &r.DeviceRequest.Request); err != nil {
		return err
	}
	r.DeviceRequest.UserCodeState = userCodeState
	if session != nil {
		r.DeviceRequest.Request.Session = session
	}
	return nil
}

func dropJSONClientField(raw map[string]interface{}) error {
	clientData, exists := raw["client"]
	if !exists || clientData == nil {
		return nil
	}
	clientBytes, err := json.Marshal(clientData)
	if err != nil {
		return fmt.Errorf("failed to marshal client data: %w", err)
	}
	var client fosite.DefaultClient
	if err := json.Unmarshal(clientBytes, &client); err != nil {
		return fmt.Errorf("failed to unmarshal client: %w", err)
	}
	delete(raw, "client")
	return nil
}

func takeStoredSession(raw map[string]interface{}) (fosite.Session, error) {
	sessionData, exists := raw["session"]
	if !exists || sessionData == nil {
		return nil, nil
	}
	sessionBytes, err := json.Marshal(sessionData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal session data: %w", err)
	}
	session, err := unmarshalStoredSession(sessionBytes)
	if err != nil {
		return nil, err
	}
	delete(raw, "session")
	return session, nil
}

func unmarshalStoredSession(sessionBytes []byte) (fosite.Session, error) {
	var session openid.DefaultSession
	if err := json.Unmarshal(sessionBytes, &session); err == nil {
		return &session, nil
	}
	var tokenExchangeSession rfc8693.TokenExchangeSession
	if err := json.Unmarshal(sessionBytes, &tokenExchangeSession); err == nil {
		return &tokenExchangeSession, nil
	}
	var defaultSession fosite.DefaultSession
	if err := json.Unmarshal(sessionBytes, &defaultSession); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session as any known type: %w", err)
	}
	return &defaultSession, nil
}

func (r *RequestWithClientID) unmarshalRequestBody(raw map[string]interface{}, session fosite.Session) error {
	modifiedData, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if r.Type == "AccessRequest" {
		r.AccessRequest = &fosite.AccessRequest{}
		if err := json.Unmarshal(modifiedData, r.AccessRequest); err != nil {
			return err
		}
		if session != nil {
			r.AccessRequest.Session = session
		}
		return nil
	}
	r.Request = &fosite.Request{}
	if err := json.Unmarshal(modifiedData, r.Request); err != nil {
		return err
	}
	if session != nil {
		r.Request.Session = session
	}
	return nil
}
