package apis

import (
	"encoding/json"

	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/tools/replica"
)

// HandleRemoteOAuth2ForTest delivers a provider's error that another replica received.
func HandleRemoteOAuth2ForTest(app core.App, state, providerError string) {
	data, _ := json.Marshal(OAuth2RedirectData{State: state, Error: providerError})
	raw, _ := json.Marshal(oauth2ForwardEvent{State: state, Data: data})
	handleRemoteOAuth2(app, replica.Message{Data: raw})
}
