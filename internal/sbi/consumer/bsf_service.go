package consumer

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/NFDisc"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/pkg/factory"
	"github.com/free5gc/util/serviceuri"
)

type nbsfService struct {
	consumer *Consumer

	httpClientMu sync.Mutex
	httpClient   *http.Client
}

func (s *nbsfService) getHTTPClient() *http.Client {
	s.httpClientMu.Lock()
	defer s.httpClientMu.Unlock()
	if s.httpClient == nil {
		s.httpClient = &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			// #nosec G402 -- Verification is controlled by the NF configuration.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !s.consumer.Config().GetTLSVerify()},
		}}
	}
	return s.httpClient
}

// isBSFEnabled checks if BSF integration is enabled in configuration
func (s *nbsfService) isBSFEnabled() bool {
	config := factory.PcfConfig

	// Default to false if BSF config is not specified
	if config.Configuration.Bsf == nil {
		return false
	}

	return config.Configuration.Bsf.Enable
}

// selectBSF discovers and selects BSF for PCF binding registration
func (s *nbsfService) selectBSF() (*models.Nrf_NFDisc_NFProfile, string, error) {
	// Discover BSF via NRF
	targetNfType := models.Nrf_NFMgmt_NFType_BSF
	requesterNfType := models.Nrf_NFMgmt_NFType_PCF
	request := NFDisc.SearchNFInstancesRequest{
		TargetNfType:    &targetNfType,
		RequesterNfType: &requesterNfType,
	}

	// Use existing NRF discovery service
	result, err := s.consumer.nnrfService.SendSearchNFInstances(
		s.consumer.Context().NrfUri,
		targetNfType,
		requesterNfType,
		request,
	)
	if err != nil {
		return nil, "", fmt.Errorf("BSF discovery failed: %w", err)
	}

	if result == nil || len(result.NfInstances) == 0 {
		return nil, "", fmt.Errorf("no BSF instances found")
	}

	return serviceuri.ResolveFromSearchResult(result.NfInstances, models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT,
		serviceuri.Options{AllowLegacyAbsoluteAPIPrefix: true})
}

// doBindingRequest obtains credentials for the same BSF instance that supplied the API root.
func (s *nbsfService) doBindingRequest(req *http.Request, instanceID string) (*http.Response, error) {
	ctx := s.consumer.Context()
	if ctx.OAuth2Required {
		tokenCtx, _, err := ctx.GetTokenCtxForNFInstance(models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT,
			models.Nrf_NFMgmt_NFType_BSF, instanceID)
		if err != nil {
			return nil, fmt.Errorf("obtain BSF management token: %w", err)
		}
		source, ok := tokenCtx.Value(openapi.ContextOAuth2).(oauth2.TokenSource)
		if !ok {
			return nil, fmt.Errorf("BSF management token source missing")
		}
		token, err := source.Token()
		if err != nil {
			return nil, fmt.Errorf("read BSF management token: %w", err)
		}
		if !token.Valid() || !strings.EqualFold(token.Type(), "Bearer") {
			return nil, fmt.Errorf("invalid BSF management token")
		}
		token.SetAuthHeader(req)
	}
	return s.getHTTPClient().Do(req)
}

// pcfBindingIdentity returns pcfFqdn and pcfIpEndPoints of the PcfBinding
// (TS 29.521): an FQDN, never a URL, and/or IP endpoints.
func pcfBindingIdentity(ctx *pcf_context.PCFContext) (string, []models.Nrf_NFMgmt_IpEndPoint) {
	if s, ok := ctx.NfService[models.Nrf_NFMgmt_ServiceName_NPCF_POLICYAUTHORIZATION]; ok {
		return s.Fqdn, s.IpEndPoints
	}
	addr := serviceuri.NewAddressing(ctx.RegisterIPv4)
	return addr.FQDN, addr.IpEndPoints(int32(ctx.SBIPort))
}

// RegisterPCFBinding registers PCF binding for a PDU session context
// A disabled BSF is skipped.
func (s *nbsfService) RegisterPCFBinding(smPolicyData *pcf_context.UeSmPolicyData) (string, error) {
	// Check if BSF is enabled in configuration
	if !s.isBSFEnabled() {
		logger.ConsumerLog.Debugf("BSF integration is disabled in configuration")
		return "", nil
	}

	instance, bsfUri, err := s.selectBSF()
	if err != nil {
		return "", err
	}

	// Extract data from policy context
	ctx := smPolicyData.PolicyContext
	if ctx == nil {
		return "", fmt.Errorf("policy context is nil")
	}

	// Get PCF service information
	pcfContext := s.consumer.Context()
	pcfFqdn, pcfIpEndPoints := pcfBindingIdentity(pcfContext)

	// Create binding request
	binding := models.Bsf_Mgmt_PcfBinding{
		Supi:           ctx.Supi,
		Gpsi:           ctx.Gpsi,
		Ipv4Addr:       ctx.Ipv4Address,
		Ipv6Prefix:     ctx.Ipv6AddressPrefix,
		IpDomain:       ctx.IpDomain,
		Dnn:            ctx.Dnn,
		Snssai:         ctx.SliceInfo,
		PcfFqdn:        pcfFqdn,
		PcfIpEndPoints: pcfIpEndPoints,
		PcfId:          pcfContext.NfId,
	}

	// Marshal binding request
	jsonData, err := json.Marshal(binding)
	if err != nil {
		return "", fmt.Errorf("failed to marshal binding: %w", err)
	}

	// Create HTTP request
	createURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings", bsfUri)
	req, err := http.NewRequestWithContext(s.consumer.CancelContext(), "POST", createURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Add headers
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// Send request
	resp, err := s.doBindingRequest(req, instance.NfInstanceId)
	if err != nil {
		logger.ConsumerLog.Errorf("Failed to register PCF binding in BSF: %v", err)
		return "", err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusCreated {
		location, locationErr := resp.Location()
		if locationErr != nil {
			return "", fmt.Errorf("invalid BSF binding Location: %w", locationErr)
		}
		collectionPath := strings.TrimSuffix(req.URL.EscapedPath(), "/") + "/"
		id, found := strings.CutPrefix(location.EscapedPath(), collectionPath)
		if !found || id == "" || id == "." || id == ".." || strings.Contains(id, "/") {
			return "", fmt.Errorf("BSF Location does not identify an individual binding")
		}
		return id, nil
	}

	return "", fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}

// UpdatePCFBinding updates existing PCF binding in BSF
// A disabled BSF or an empty binding ID is skipped.
func (s *nbsfService) UpdatePCFBinding(bindingId string, smPolicyData *pcf_context.UeSmPolicyData) error {
	// Check if BSF is enabled in configuration
	if !s.isBSFEnabled() {
		logger.ConsumerLog.Debugf("BSF integration is disabled in configuration")
		return nil
	}

	// If no binding ID, skip BSF update (fallback mode)
	if bindingId == "" {
		logger.ConsumerLog.Debugf("No BSF binding ID provided, skipping BSF update")
		return nil
	}

	instance, bsfUri, err := s.selectBSF()
	if err != nil {
		return err
	}

	// Extract data from policy context for updates
	ctx := smPolicyData.PolicyContext
	if ctx == nil {
		return fmt.Errorf("policy context is nil")
	}

	// Create patch updates with current context data
	updates := map[string]interface{}{}

	// Only include non-empty fields for updates
	if ctx.Ipv4Address != "" {
		updates["ipv4Addr"] = ctx.Ipv4Address
	}
	if ctx.Ipv6AddressPrefix != "" {
		updates["ipv6Prefix"] = ctx.Ipv6AddressPrefix
	}
	if ctx.IpDomain != "" {
		updates["ipDomain"] = ctx.IpDomain
	}

	// Add PCF info updates
	pcfContext := s.consumer.Context()
	pcfFqdn, pcfIpEndPoints := pcfBindingIdentity(pcfContext)
	if pcfFqdn != "" {
		updates["pcfFqdn"] = pcfFqdn
	}
	if len(pcfIpEndPoints) > 0 {
		updates["pcfIpEndPoints"] = pcfIpEndPoints
	}

	// Marshal updates
	jsonData, err := json.Marshal(updates)
	if err != nil {
		return fmt.Errorf("failed to marshal updates: %w", err)
	}

	// Create HTTP request
	updateURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings/%s", bsfUri, bindingId)
	req, err := http.NewRequestWithContext(s.consumer.CancelContext(), "PATCH", updateURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// Add headers
	req.Header.Set("Content-Type", "application/json-patch+json")
	req.Header.Set("Accept", "application/json")

	// Send request
	resp, err := s.doBindingRequest(req, instance.NfInstanceId)
	if err != nil {
		logger.ConsumerLog.Errorf("Failed to update PCF binding in BSF: %v", err)
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusOK {
		logger.ConsumerLog.Infof("Successfully updated PCF binding %s in BSF", bindingId)
		return nil
	}

	return fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}

// DeletePCFBinding removes PCF binding from BSF
// A disabled BSF or an empty binding ID is skipped.
func (s *nbsfService) DeletePCFBinding(bindingId string) error {
	// Check if BSF is enabled in configuration
	if !s.isBSFEnabled() {
		logger.ConsumerLog.Debugf("BSF integration is disabled in configuration")
		return nil
	}

	// If no binding ID, skip BSF deletion (fallback mode)
	if bindingId == "" {
		logger.ConsumerLog.Debugf("No BSF binding ID provided, skipping BSF deletion")
		return nil
	}

	instance, bsfUri, err := s.selectBSF()
	if err != nil {
		return err
	}

	// Create HTTP request
	deleteURL := fmt.Sprintf("%s/nbsf-management/v1/pcfBindings/%s", bsfUri, bindingId)
	req, err := http.NewRequestWithContext(s.consumer.CancelContext(), "DELETE", deleteURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// Send request
	resp, err := s.doBindingRequest(req, instance.NfInstanceId)
	if err != nil {
		logger.ConsumerLog.Errorf("Failed to delete PCF binding from BSF: %v", err)
		return err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logger.ConsumerLog.Warnf("Failed to close response body: %v", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		logger.ConsumerLog.Infof("Successfully deleted PCF binding %s from BSF", bindingId)
		return nil
	}

	return fmt.Errorf("unexpected response status: %d", resp.StatusCode)
}
