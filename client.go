package dreamhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"go.uber.org/zap"
)

// apiURL is DreamHost's REST API (https://developers.dreamhost.com/).
const apiURL = "https://api.dreamhost.com/v1"

// httpClient bounds each request. a task that takes longer is polled.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// fieldNames maps each record type we can write to its one field in the
// API's DnsRecordInput. types with several fields (e.g., SRV, CAA) aren't
// supported.
var fieldNames = map[string]string{
	"A":     "ip",
	"AAAA":  "ip",
	"CNAME": "content",
	"NS":    "content",
	"PTR":   "content",
	"ALIAS": "content",
	"TXT":   "content",
}

type apiRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	// Fields holds the record's parts by name. some are numbers (e.g., an
	// MX priority, an SRV port), so values are whatever the JSON holds
	Fields map[string]any `json:"fields,omitempty"`
	// IsProtected marks a record DreamHost manages, which can't be changed
	IsProtected bool `json:"isProtected,omitempty"`
}

// field is the record's field name as text, or "" when it has none.
func (r apiRecord) field(name string) string {
	switch v := r.Fields[name].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

type apiTask struct {
	TaskID string `json:"taskId"`
	Status string `json:"status"`
}

// APIError is an error response from DreamHost. Code is stable (e.g.,
// dns_record_not_found), and Message is for people.
type APIError struct {
	Status        int    `json:"-"`
	Code          string `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlationId"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("dreamhost: %d %s: %s (correlation id %s)",
		e.Status, e.Code, e.Message, e.CorrelationID)
}

func isCode(err error, code string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// do sends a request to the API and decodes a 2xx response into out, if out
// is non-nil. any other status comes back as an *APIError.
func (p *Provider) do(ctx context.Context, method, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, apiURL+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{Status: resp.StatusCode}
		if json.Unmarshal(respBody, apiErr) != nil || apiErr.Code == "" {
			apiErr.Code = "unknown"
			apiErr.Message = strings.TrimSpace(string(respBody))
		}
		return apiErr
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

// zonePath is the API path for zone. libdns gives us the zone with a
// trailing dot, and the API wants it without.
func zonePath(zone string) string {
	return "/dns/" + url.PathEscape(strings.TrimSuffix(zone, "."))
}

// listRecords returns the records in zone, filtered to name and typ when
// they're non-empty.
func (p *Provider) listRecords(ctx context.Context, zone, name, typ string) ([]apiRecord, error) {
	q := url.Values{}
	if name != "" {
		q.Set("name", name)
	}
	if typ != "" {
		q.Set("type", typ)
	}
	path := zonePath(zone)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var list struct {
		Data []apiRecord `json:"data"`
	}
	if err := p.do(ctx, http.MethodGet, path, nil, &list); err != nil {
		return nil, err
	}
	return list.Data, nil
}

// createRecord adds rr to zone and waits for DreamHost to apply it. an
// identical existing record counts as success (e.g., an ACME challenge left
// over from an interrupted attempt).
func (p *Provider) createRecord(ctx context.Context, zone string, rr libdns.RR) error {
	field, ok := fieldNames[rr.Type]
	if !ok {
		return fmt.Errorf("dreamhost: record type %s isn't supported", rr.Type)
	}
	body := map[string][]apiRecord{"records": {{
		Name:   rr.Name,
		Type:   rr.Type,
		Fields: map[string]any{field: rr.Data},
	}}}
	var task apiTask
	err := p.do(ctx, http.MethodPost, zonePath(zone), body, &task)
	if isCode(err, "dns_record_already_exists") {
		return nil
	}
	if err != nil {
		return err
	}
	return p.waitForTask(ctx, task)
}

// deleteRecord asks DreamHost to remove rr from zone, and a record that's
// already gone counts as success. it doesn't wait for the task: that takes
// minutes, longer than certmagic gives a cleanup, and nothing after a cleanup
// depends on the record being gone.
func (p *Provider) deleteRecord(ctx context.Context, zone string, rr libdns.RR) error {
	field, ok := fieldNames[rr.Type]
	if !ok {
		return fmt.Errorf("dreamhost: record type %s isn't supported", rr.Type)
	}
	// DELETE wants the API's canonical value, which can differ from the field
	// we sent (e.g., quoting), so find the record by its field first
	existing, err := p.listRecords(ctx, zone, rr.Name, rr.Type)
	if err != nil {
		return err
	}
	for _, rec := range existing {
		if rec.field(field) != rr.Data {
			continue
		}
		return p.deleteAPIRecord(ctx, zone, rec)
	}
	p.getLogger().Info("[dreamhost] no DNS record to delete",
		zap.String("zone", zone),
		zap.String("name", rr.Name),
		zap.String("data", rr.Data))
	return nil
}

// deleteAPIRecord asks DreamHost to remove rec, a record as listRecords
// returned it, and a record that's already gone counts as success. like
// deleteRecord, it doesn't wait for the task.
func (p *Provider) deleteAPIRecord(ctx context.Context, zone string, rec apiRecord) error {
	body := map[string]apiRecord{"record": {
		Name:  rec.Name,
		Type:  rec.Type,
		Value: rec.Value,
	}}
	var task apiTask
	err := p.do(ctx, http.MethodDelete, zonePath(zone), body, &task)
	if isCode(err, "dns_record_not_found") {
		return nil
	}
	if err != nil {
		return err
	}
	p.getLogger().Info("[dreamhost] deleting DNS record",
		zap.String("zone", zone),
		zap.String("name", rec.Name),
		zap.String("value", rec.Value),
		zap.String("task_id", task.TaskID))
	return nil
}

// updateRecord replaces current, a record as listRecords returned it, with
// rr in one change, and waits for DreamHost to apply it. replacing in place
// means the name is never left without a record, as it would be between a
// delete and a create.
func (p *Provider) updateRecord(ctx context.Context, zone string, current apiRecord, rr libdns.RR) error {
	field, ok := fieldNames[rr.Type]
	if !ok {
		return fmt.Errorf("dreamhost: record type %s isn't supported", rr.Type)
	}
	body := map[string]apiRecord{
		"currentRecord": {Name: current.Name, Type: current.Type, Value: current.Value},
		"newRecord":     {Name: rr.Name, Type: rr.Type, Fields: map[string]any{field: rr.Data}},
	}
	var task apiTask
	if err := p.do(ctx, http.MethodPut, zonePath(zone), body, &task); err != nil {
		return err
	}
	p.getLogger().Info("[dreamhost] updating DNS record",
		zap.String("zone", zone),
		zap.String("name", rr.Name),
		zap.String("from", current.Value),
		zap.String("to", rr.Data),
		zap.String("task_id", task.TaskID))
	return p.waitForTask(ctx, task)
}

// waitForTask polls task until it finishes. success means DreamHost has
// applied the change, NOT that its nameservers serve it yet.
func (p *Provider) waitForTask(ctx context.Context, task apiTask) error {
	for {
		switch task.Status {
		case "success":
			return nil
		case "failure", "died", "killed", "canceled":
			return fmt.Errorf("dreamhost: task %s ended with status %s", task.TaskID, task.Status)
		}
		// scheduled, or a status added to the API after this was written
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := p.do(ctx, http.MethodGet, "/tasks/"+url.PathEscape(task.TaskID), nil, &task); err != nil {
			return err
		}
	}
}
