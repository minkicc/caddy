// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package aliyuncdn provides an event handler which synchronizes managed
// certificates to Alibaba Cloud CDN.
package aliyuncdn

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // Alibaba Cloud RPC API requires HMAC-SHA1 signing.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
)

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler synchronizes certificates obtained by CertMagic to Alibaba Cloud CDN.
type Handler struct {
	// Alibaba Cloud access key ID. Placeholders such as {$ALIYUN_ACCESS_KEY_ID}
	// are supported.
	AccessKeyID string `json:"access_key_id,omitempty"`
	// Alibaba Cloud access key secret. Placeholders are supported.
	AccessKeySecret string `json:"access_key_secret,omitempty"`
	// Optional STS security token.
	SecurityToken string `json:"security_token,omitempty"`
	// Alibaba Cloud region. It is sent to the CDN RPC API when set.
	Region string `json:"region,omitempty"`
	// Optional CDN API endpoint. The default is https://cdn.aliyuncs.com.
	Endpoint string `json:"endpoint,omitempty"`
	// Accelerated domain names to update. Up to 10 names are sent per request.
	Domains []string `json:"domains,omitempty"`
	// Certificate name prefix in Alibaba Cloud. The handler adds the issuance
	// time and certificate fingerprint to keep renewals unique.
	CertName string `json:"cert_name,omitempty"`
	// If true, overwrite an existing certificate with the same name.
	ForceSet bool `json:"force_set,omitempty"`

	storage certmagic.Storage
	client  *http.Client
	logger  *zap.Logger
}

// CaddyModule returns the module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "events.handlers.aliyun_cdn",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision prepares the handler for use.
func (h *Handler) Provision(ctx caddy.Context) error {
	repl := caddy.NewReplacer()
	var err error
	for field, value := range map[string]*string{
		"access_key_id":     &h.AccessKeyID,
		"access_key_secret": &h.AccessKeySecret,
		"security_token":    &h.SecurityToken,
		"region":            &h.Region,
		"endpoint":          &h.Endpoint,
		"cert_name":         &h.CertName,
	} {
		if *value == "" {
			continue
		}
		*value, err = repl.ReplaceOrErr(*value, true, true)
		if err != nil {
			return fmt.Errorf("invalid %s: %v", field, err)
		}
	}
	if h.AccessKeyID == "" || h.AccessKeySecret == "" {
		return errors.New("access_key_id and access_key_secret are required")
	}
	if len(h.Domains) == 0 {
		return errors.New("at least one CDN domain is required")
	}
	for i, domain := range h.Domains {
		h.Domains[i], err = repl.ReplaceOrErr(domain, true, true)
		if err != nil {
			return fmt.Errorf("invalid domain: %v", err)
		}
		h.Domains[i] = strings.TrimSpace(h.Domains[i])
		if h.Domains[i] == "" {
			return errors.New("CDN domains must not be empty")
		}
	}
	if h.Endpoint == "" {
		h.Endpoint = "https://cdn.aliyuncs.com"
	}
	u, err := url.Parse(h.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("endpoint must be an HTTPS URL")
	}
	h.storage = ctx.Storage()
	h.client = &http.Client{Timeout: 30 * time.Second}
	h.logger = ctx.Logger()
	return nil
}

// Validate validates the handler configuration.
func (h *Handler) Validate() error {
	if len(h.Domains) == 0 {
		return errors.New("at least one CDN domain is required")
	}
	return nil
}

// Handle synchronizes a newly obtained or renewed certificate.
func (h *Handler) Handle(ctx context.Context, event caddy.Event) error {
	if event.Name() != "cert_obtained" {
		return nil
	}
	identifier, ok := event.Data["identifier"].(string)
	if !ok || identifier == "" {
		return errors.New("cert_obtained event has no identifier")
	}
	certKey, ok := event.Data["certificate_path"].(string)
	if !ok || certKey == "" {
		return errors.New("cert_obtained event has no certificate path")
	}
	privateKeyKey, ok := event.Data["private_key_path"].(string)
	if !ok || privateKeyKey == "" {
		return errors.New("cert_obtained event has no private key path")
	}
	certPEM, err := h.storage.Load(ctx, certKey)
	if err != nil {
		return fmt.Errorf("loading certificate from storage: %w", err)
	}
	keyPEM, err := h.storage.Load(ctx, privateKeyKey)
	if err != nil {
		return fmt.Errorf("loading private key from storage: %w", err)
	}
	domains, err := coveredDomains(certPEM, h.Domains)
	if err != nil {
		return err
	}
	if err := h.syncCertificate(ctx, identifier, domains, string(certPEM), string(keyPEM)); err != nil {
		return err
	}
	return nil
}

func (h *Handler) syncCertificate(ctx context.Context, identifier string, domains []string, certPEM, keyPEM string) error {
	fingerprint, err := certificateFingerprint([]byte(certPEM))
	if err != nil {
		return err
	}
	markerKey := "aliyun_cdn/synced/" + fingerprint
	if h.alreadySynced(ctx, markerKey, domains) {
		h.logger.Debug("certificate already synchronized to Alibaba Cloud CDN",
			zap.Strings("domains", domains),
			zap.String("fingerprint", fingerprint))
		return nil
	}

	certName := h.certificateName(identifier, fingerprint)
	if err := h.updateCDN(ctx, certName, domains, certPEM, keyPEM); err != nil {
		return err
	}
	record, err := json.Marshal(struct {
		Domains      []string `json:"domains"`
		Synchronized string   `json:"synchronized"`
	}{
		Domains:      domains,
		Synchronized: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("encoding certificate sync marker: %w", err)
	}
	if err := h.storage.Store(ctx, markerKey, record); err != nil {
		return fmt.Errorf("saving certificate sync marker: %w", err)
	}
	h.logger.Info("synchronized certificate to Alibaba Cloud CDN",
		zap.Strings("domains", domains),
		zap.String("certificate", certName),
		zap.String("fingerprint", fingerprint))
	return nil
}

func (h *Handler) alreadySynced(ctx context.Context, markerKey string, domains []string) bool {
	record, err := h.storage.Load(ctx, markerKey)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			h.logger.Warn("could not load certificate sync marker",
				zap.String("marker", markerKey),
				zap.Error(err))
		}
		return false
	}
	var marker struct {
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(record, &marker); err != nil {
		h.logger.Warn("could not decode certificate sync marker",
			zap.String("marker", markerKey),
			zap.Error(err))
		return false
	}
	synced := make(map[string]struct{}, len(marker.Domains))
	for _, domain := range marker.Domains {
		synced[domain] = struct{}{}
	}
	for _, domain := range domains {
		if _, ok := synced[domain]; !ok {
			return false
		}
	}
	return true
}

func (h *Handler) certificateName(identifier, fingerprint string) string {
	base := h.CertName
	if base == "" {
		base = identifier
	}
	base = sanitizeCertificateName(base)
	const maxBaseLength = 64
	if len(base) > maxBaseLength {
		base = base[:maxBaseLength]
	}
	shortFingerprint := fingerprint
	if len(shortFingerprint) > 12 {
		shortFingerprint = shortFingerprint[:12]
	}
	return fmt.Sprintf("%s-%d-%s", base, time.Now().UTC().Unix(), shortFingerprint)
}

func sanitizeCertificateName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			b.WriteRune(r)
		case r == '*':
			b.WriteString("wildcard")
		default:
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "certificate"
	}
	return b.String()
}

func coveredDomains(certPEM []byte, domains []string) ([]string, error) {
	rest := certPEM
	var certs []*x509.Certificate
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("certificate does not contain a PEM certificate")
	}
	covered := make([]string, 0, len(domains))
	for _, domain := range domains {
		if err := certs[0].VerifyHostname(domain); err == nil {
			covered = append(covered, domain)
		}
	}
	if len(covered) == 0 {
		return nil, errors.New("certificate does not cover any configured CDN domain")
	}
	return covered, nil
}

func certificateFingerprint(certPEM []byte) (string, error) {
	rest := certPEM
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("parsing certificate: %w", err)
		}
		fingerprint := sha256.Sum256(cert.Raw)
		return fmt.Sprintf("%x", fingerprint), nil
	}
	return "", errors.New("certificate does not contain a PEM certificate")
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	aliyun_cdn {
//		access_key_id <id>
//		access_key_secret <secret>
//		security_token <token>
//		region <region>
//		endpoint <https-url>
//		domains <domain> [<domain> ...]
//		cert_name <name>
//		force_set
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	for d.NextBlock(0) {
		switch d.Val() {
		case "access_key_id":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.AccessKeyID = d.Val()
		case "access_key_secret":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.AccessKeySecret = d.Val()
		case "security_token":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.SecurityToken = d.Val()
		case "region":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.Region = d.Val()
		case "endpoint":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.Endpoint = d.Val()
		case "domains":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.Domains = append(h.Domains, d.Val())
			for d.NextArg() {
				h.Domains = append(h.Domains, d.Val())
			}
		case "cert_name":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.CertName = d.Val()
		case "force_set":
			h.ForceSet = true
		default:
			return d.Errf("unrecognized subdirective: %s", d.Val())
		}
		if d.NextArg() && d.Val() != "" {
			return d.ArgErr()
		}
	}
	return nil
}

func (h *Handler) updateCDN(ctx context.Context, certName string, domains []string, certPEM, keyPEM string) error {
	params := map[string]string{
		"AccessKeyId":      h.AccessKeyID,
		"Action":           "BatchSetCdnDomainServerCertificate",
		"CertName":         certName,
		"CertType":         "upload",
		"DomainName":       strings.Join(domains, ","),
		"Format":           "JSON",
		"ForceSet":         boolString(h.ForceSet),
		"SSLPri":           keyPEM,
		"SSLProtocol":      "on",
		"SSLPub":           certPEM,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   uuid.NewString(),
		"SignatureVersion": "1.0",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"Version":          "2018-05-10",
	}
	if h.Region != "" {
		params["Region"] = h.Region
	}
	if h.SecurityToken != "" {
		params["SecurityToken"] = h.SecurityToken
	}
	params["Signature"] = sign(params, h.AccessKeySecret)
	form := url.Values{}
	for key, value := range params {
		form.Set(key, value)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.Endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("creating Alibaba Cloud CDN request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("calling Alibaba Cloud CDN: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading Alibaba Cloud CDN response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("alibaba cloud CDN returned HTTP %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var apiResponse struct {
		Code      string `json:"Code"`
		Message   string `json:"Message"`
		RequestID string `json:"RequestId"`
	}
	if err := json.Unmarshal(body, &apiResponse); err == nil && apiResponse.Code != "" {
		return fmt.Errorf("alibaba cloud CDN rejected certificate update: %s (%s)", apiResponse.Code, apiResponse.Message)
	}
	return nil
}

func sign(params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		if key != "Signature" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var canonical strings.Builder
	for i, key := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(percentEncode(key))
		canonical.WriteByte('=')
		canonical.WriteString(percentEncode(params[key]))
	}
	stringToSign := "POST&%2F&" + percentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func percentEncode(value string) string {
	return strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(url.QueryEscape(value))
}

func boolString(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

// Interface guards
var (
	_ caddy.Provisioner     = (*Handler)(nil)
	_ caddy.Validator       = (*Handler)(nil)
	_ caddyfile.Unmarshaler = (*Handler)(nil)
	_ caddyevents.Handler   = (*Handler)(nil)
)
