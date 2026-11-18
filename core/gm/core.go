package gm

import (
	"sync"

	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

type GroupManager[T any] struct {
	GroupSecretKey         zkbanw.GroupSecretKey
	GroupPublicKey         zkbanw.GroupPublicKey
	JoinVerifyKey          *groth16.VerifyingKey
	UpdateVerifyKey        *precomputes.PreparedUpdateRequestVerifyingKey
	MaxPeriods             int
	PreparedSnarkVerifiers map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier
	DB                     *DB
	updateMu               sync.Mutex
	authMu                 sync.Mutex
	authPrecomputes        *coreverifier.PreparedAuthSnarkVerifier
	rlMu                   sync.Mutex
	rlVersion              uint64
	revocationLists        map[corecore.KeyIndex]zkbanw.RevocationList
}

func Default[T any](gsk []byte, dbConfig *DBConfig) (*GroupManager[T], error) {
	joinVerifierKey, err := load.LoadBasicGroupManagerKey("join")
	if err != nil {
		return nil, err
	}

	updateVerifyKey, err := load.LoadGroupManagerKey(corecore.UpdateKeyName, "update")
	if err != nil {
		return nil, err
	}

	gskw, err := zkbanw.GroupSecretKeyFromBytes(gsk)
	if err != nil {
		return nil, err
	}

	gpk := gskw.Public()
	groupKey := &zkbanw.GroupPublicKey{PublicKey: gpk}
	nonRevocationKey, err := corecore.LoadNonRevocationKey(groupKey)
	if err != nil {
		return nil, err
	}
	updateVerifier, err := precomputes.NewUpdateVerificationKeyBLS12381(*updateVerifyKey, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	db, err := NewDB(dbConfig)
	if err != nil {
		return nil, err
	}

	g := GroupManager[T]{
		GroupSecretKey:         *gskw,
		GroupPublicKey:         *groupKey,
		JoinVerifyKey:          joinVerifierKey,
		UpdateVerifyKey:        updateVerifier,
		MaxPeriods:             nonRevocationKey.MaxPeriods,
		PreparedSnarkVerifiers: make(map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier),
		DB:                     db,
	}

	return &g, nil
}
