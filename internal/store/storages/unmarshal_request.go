package storages

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
)

func parseRequestEnvelope(data []byte) (raw map[string]interface{}, clientID, typ string, requestData []byte, err error) {
	if err = json.Unmarshal(data, &raw); err != nil {
		log.Printf("❌ UnmarshalRequestWithClientID: failed to unmarshal raw: %v", err)
		return nil, "", "", nil, err
	}
	clientID, _ = raw["_client_id"].(string)
	typ, _ = raw["_type"].(string)
	delete(raw, "_client_id")
	delete(raw, "_type")
	requestData, err = json.Marshal(raw)
	if err != nil {
		return nil, "", "", nil, err
	}
	return raw, clientID, typ, requestData, nil
}

func unmarshalTypedRequester(typ string, raw map[string]interface{}, requestData []byte, clientID string) (fosite.Requester, error) {
	switch typ {
	case "Request":
		return unmarshalFositeRequest(raw, clientID)
	case "AccessRequest":
		var req fosite.AccessRequest
		if err := json.Unmarshal(requestData, &req); err != nil {
			log.Printf("❌ UnmarshalRequestWithClientID: failed to unmarshal AccessRequest: %v", err)
			return nil, err
		}
		return &req, nil
	default:
		return nil, fmt.Errorf("unknown type: %s", typ)
	}
}

func unmarshalFositeRequest(raw map[string]interface{}, clientID string) (*fosite.Request, error) {
	sessionData, clientData := extractSessionAndClient(raw)
	requestData, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var req fosite.Request
	if err := json.Unmarshal(requestData, &req); err != nil {
		log.Printf("❌ UnmarshalRequestWithClientID: failed to unmarshal Request: %v", err)
		return nil, err
	}
	if err := attachUnmarshaledSession(&req, sessionData); err != nil {
		return nil, err
	}
	if err := attachUnmarshaledClient(&req, clientData, clientID); err != nil {
		return nil, err
	}
	return &req, nil
}

func extractSessionAndClient(raw map[string]interface{}) (sessionData, clientData interface{}) {
	if sess, ok := raw["session"]; ok {
		sessionData = sess
		delete(raw, "session")
	}
	if client, ok := raw["client"]; ok {
		clientData = client
		delete(raw, "client")
	}
	return sessionData, clientData
}

func attachUnmarshaledSession(req *fosite.Request, sessionData interface{}) error {
	if sessionData == nil {
		return nil
	}
	sessionBytes, err := json.Marshal(sessionData)
	if err != nil {
		return err
	}
	var session openid.DefaultSession
	if err := json.Unmarshal(sessionBytes, &session); err != nil {
		log.Printf("❌ UnmarshalRequestWithClientID: failed to unmarshal session: %v", err)
		return err
	}
	req.Session = &session
	return nil
}

func attachUnmarshaledClient(req *fosite.Request, clientData interface{}, clientID string) error {
	if clientData == nil || clientID != "" {
		return nil
	}
	clientBytes, err := json.Marshal(clientData)
	if err != nil {
		return err
	}
	var client fosite.DefaultClient
	if err := json.Unmarshal(clientBytes, &client); err != nil {
		log.Printf("❌ UnmarshalRequestWithClientID: failed to unmarshal client: %v", err)
		return err
	}
	req.Client = &client
	return nil
}

func attachClientByID(getClient func(ctx context.Context, id string) (fosite.Client, error), request fosite.Requester, clientID string) error {
	if clientID == "" {
		return nil
	}
	client, err := getClient(context.Background(), clientID)
	if err != nil {
		log.Printf("❌ UnmarshalRequestWithClientID: GetClient error for %s: %v", clientID, err)
		return err
	}
	switch req := request.(type) {
	case *fosite.Request:
		req.Client = client
	case *fosite.AccessRequest:
		req.Client = client
	}
	log.Printf("✅ UnmarshalRequestWithClientID: set client %s on request", clientID)
	return nil
}

func grantedScopesFromSession(req fosite.Requester) []string {
	ds := openidSessionFromRequester(req)
	if ds == nil || ds.Claims == nil || ds.Claims.Extra == nil {
		return nil
	}
	raw, ok := ds.Claims.Extra["granted_scopes"]
	if !ok {
		return nil
	}
	return stringSliceFromExtra(raw)
}

func openidSessionFromRequester(req fosite.Requester) *openid.DefaultSession {
	if req == nil {
		return nil
	}
	ds, ok := req.GetSession().(*openid.DefaultSession)
	if !ok {
		return nil
	}
	return ds
}

func stringSliceFromExtra(raw interface{}) []string {
	switch v := raw.(type) {
	case []string:
		return append([]string{}, v...)
	case []interface{}:
		var scopes []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				scopes = append(scopes, s)
			}
		}
		return scopes
	default:
		return nil
	}
}

func backfillAccessRequestGrants(ar *fosite.AccessRequest, requestedScope, requestedAudience fosite.Arguments, clientID string) {
	if len(ar.GrantedScope) == 0 && len(requestedScope) > 0 {
		ar.GrantedScope = append(fosite.Arguments{}, requestedScope...)
		log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedScope from RequestedScope for client %s", clientID)
	}
	if len(ar.GrantedAudience) == 0 && len(requestedAudience) > 0 {
		ar.GrantedAudience = append(fosite.Arguments{}, requestedAudience...)
		log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedAudience from RequestedAudience for client %s", clientID)
	}
	if len(ar.GrantedScope) != 0 || len(requestedScope) != 0 {
		return
	}
	scopes := grantedScopesFromSession(ar)
	if len(scopes) == 0 && ar.Client != nil {
		scopes = append([]string{}, ar.Client.GetScopes()...)
	}
	if len(scopes) == 0 {
		return
	}
	ar.Request.RequestedScope = append(fosite.Arguments{}, scopes...)
	ar.GrantedScope = append(fosite.Arguments{}, scopes...)
	log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedScope from session/client scopes for client %s", clientID)
}

func backfillRequestGrants(req *fosite.Request, clientID string) {
	if len(req.GrantedScope) == 0 && len(req.RequestedScope) > 0 {
		req.GrantedScope = append(fosite.Arguments{}, req.RequestedScope...)
		log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedScope from RequestedScope for client %s", clientID)
	}
	if len(req.GrantedAudience) == 0 && len(req.RequestedAudience) > 0 {
		req.GrantedAudience = append(fosite.Arguments{}, req.RequestedAudience...)
		log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedAudience from RequestedAudience for client %s", clientID)
	}
	if len(req.GrantedScope) != 0 || len(req.RequestedScope) != 0 {
		return
	}
	scopes := grantedScopesFromSession(req)
	if len(scopes) == 0 && req.Client != nil {
		scopes = append([]string{}, req.Client.GetScopes()...)
	}
	if len(scopes) == 0 {
		return
	}
	req.RequestedScope = append(fosite.Arguments{}, scopes...)
	req.GrantedScope = append(fosite.Arguments{}, scopes...)
	log.Printf("🔧 UnmarshalRequestWithClientID: backfilled GrantedScope from session/client scopes for client %s", clientID)
}

func backfillPostgresRequesterGrants(request fosite.Requester, clientID string) {
	if ar, ok := request.(*fosite.AccessRequest); ok {
		backfillAccessRequestGrants(ar, ar.RequestedScope, ar.RequestedAudience, clientID)
		return
	}
	if req, ok := request.(*fosite.Request); ok {
		backfillRequestGrants(req, clientID)
	}
}

func backfillSQLiteRequesterGrants(request fosite.Requester, clientID string) {
	if ar, ok := request.(*fosite.AccessRequest); ok {
		backfillAccessRequestGrants(ar, ar.Request.RequestedScope, ar.Request.RequestedAudience, clientID)
		return
	}
	if req, ok := request.(*fosite.Request); ok {
		backfillRequestGrants(req, clientID)
	}
}
