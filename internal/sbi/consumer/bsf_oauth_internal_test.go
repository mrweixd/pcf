package consumer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/pkg/factory"
)

func TestBSFBindingAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name         string
		oauth        bool
		rejectToken  bool
		omitLocation bool
	}{
		{name: "oauth off"},
		{name: "oauth on", oauth: true},
		{name: "token rejected", oauth: true, rejectToken: true},
		{name: "missing binding location", omitLocation: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bsfID, pcfID, nrfID := uuid.NewString(), uuid.NewString(), uuid.NewString()
			const collection = "/nbsf-management/v1/pcfBindings"
			var calls, tokens atomic.Int32
			bsf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc.oauth {
					assert.Equal(t, "Bearer binding-token", r.Header.Get("Authorization"))
				} else {
					assert.Empty(t, r.Header.Values("Authorization"))
				}
				switch r.Method {
				case http.MethodPost:
					assert.Equal(t, collection, r.URL.Path)
					if !tc.omitLocation {
						w.Header().Set("Location", collection+"/binding-1")
					}
					w.WriteHeader(http.StatusCreated)
				case http.MethodPatch:
					assert.Equal(t, collection+"/binding-1", r.URL.Path)
					w.WriteHeader(http.StatusOK)
				case http.MethodDelete:
					assert.Equal(t, collection+"/binding-1", r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected BSF method %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer bsf.Close()

			nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/oauth2/token":
					assert.True(t, tc.oauth)
					assert.NoError(t, r.ParseForm())
					assert.Equal(t, pcfID, r.PostForm.Get("nfInstanceId"))
					value := "discovery-token"
					scope := r.PostForm.Get("scope")
					switch scope {
					case "nnrf-disc":
						assert.Equal(t, nrfID, r.PostForm.Get("targetNfInstanceId"))
					case "nbsf-management":
						tokens.Add(1)
						assert.Equal(t, "BSF", r.PostForm.Get("targetNfType"))
						assert.Equal(t, bsfID, r.PostForm.Get("targetNfInstanceId"))
						if tc.rejectToken {
							w.WriteHeader(http.StatusForbidden)
							return
						}
						value = "binding-token"
					default:
						t.Errorf("unexpected scope %q", scope)
					}
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
						"access_token": value, "token_type": "Bearer", "expires_in": 3600, "scope": scope,
					}))
				case "/nnrf-disc/v1/nf-instances":
					if tc.oauth {
						assert.Equal(t, "Bearer discovery-token", r.Header.Get("Authorization"))
					}
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
						"validityPeriod": 60,
						"nfInstances": []any{map[string]any{
							"nfInstanceId": bsfID, "nfType": "BSF", "nfStatus": "REGISTERED",
							"nfServices": []any{map[string]any{
								"serviceName": "nbsf-management", "nfServiceStatus": "REGISTERED",
								"scheme": "http", "apiPrefix": bsf.URL,
							}},
						}},
					}))
				default:
					t.Errorf("unexpected NRF path %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			nrf.Config.Protocols = new(http.Protocols)
			nrf.Config.Protocols.SetHTTP1(true)
			nrf.Config.Protocols.SetUnencryptedHTTP2(true)
			nrf.Start()
			defer nrf.Close()

			consumer := newTestConsumer(t, &pcf_context.PCFContext{
				NfId: pcfID, NrfNfInstanceID: nrfID, NrfUri: nrf.URL, OAuth2Required: tc.oauth,
			})
			previous := factory.PcfConfig
			factory.PcfConfig = consumer.Config()
			factory.PcfConfig.Configuration.Bsf = &factory.Bsf{Enable: true}
			t.Cleanup(func() { factory.PcfConfig = previous })
			session := &pcf_context.UeSmPolicyData{
				PolicyContext: &models.Pcf_SMPolCtrl_SmPolicyContextData{Dnn: "internet"},
			}
			id, err := consumer.RegisterPCFBinding(session)
			if tc.rejectToken {
				require.Error(t, err)
				require.Error(t, consumer.UpdatePCFBinding("binding-1", session))
				require.Error(t, consumer.DeletePCFBinding("binding-1"))
				require.Zero(t, calls.Load())
				return
			}
			if tc.omitLocation {
				require.Error(t, err)
				require.Empty(t, id)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "binding-1", id)
			require.NoError(t, consumer.UpdatePCFBinding(id, session))
			require.NoError(t, consumer.DeletePCFBinding(id))
			require.EqualValues(t, 3, calls.Load())
			if tc.oauth {
				require.Positive(t, tokens.Load())
			} else {
				require.Zero(t, tokens.Load())
			}
		})
	}
}
