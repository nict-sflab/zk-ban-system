package signer

import (
	"github.com/akakou/zk-ban-system/utils/codec"
	zkbanw "github.com/akakou/zk-ban/witness"
)

type State struct {
	UserSecretKey  *zkbanw.UserSecretKey
	Credential     *zkbanw.Credential
	Period         int64
	NextCredential *zkbanw.Credential
}

func LoadState(signer []byte, period int64) (*State, error) {
	var state State
	if err := codec.Unmarshal(signer, &state); err != nil {
		return nil, err
	}
	if state.NextCredential != nil && state.Period < period {
		state.Credential = state.NextCredential
		state.NextCredential = nil
		state.Period++
	}
	return &state, nil
}

func (state *State) witness() *zkbanw.Signer {
	return &zkbanw.Signer{
		UserSecretKey: state.UserSecretKey,
		Credential:    state.Credential,
		Period:        state.Period,
	}
}
