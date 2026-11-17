package gm

import (
	"sync"

	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban/load"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

type GroupManager[T any] struct {
	GroupSecretKey         zkbanw.GroupSecretKey
	GroupPublicKey         zkbanw.GroupPublicKey
	JoinVerifyKey          *groth16.VerifyingKey
	AuthVerifyKey          *groth16.VerifyingKey
	VerifierKeys           corecore.SizedVerifyingKeys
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

	updateVerifierKeys, err := load.LoadGroupManagerUpdateKeys()
	if err != nil {
		return nil, err
	}

	authVerifyKey, err := load.LoadBasicGroupManagerKey("sign")
	if err != nil {
		return nil, err
	}

	gskw, err := zkbanw.GroupSecretKeyFromBytes(gsk)
	if err != nil {
		return nil, err
	}

	gpk := gskw.Public()
	groupKey := &zkbanw.GroupPublicKey{PublicKey: gpk}
	for _, key := range updateVerifierKeys {
		key.NonRevocationKey, err = corecore.LoadNonRevocationKey(key.Name, groupKey)
		if err != nil {
			return nil, err
		}
	}
	db, err := NewDB(dbConfig)
	if err != nil {
		return nil, err
	}

	g := GroupManager[T]{
		GroupSecretKey:         *gskw,
		GroupPublicKey:         *groupKey,
		JoinVerifyKey:          joinVerifierKey,
		AuthVerifyKey:          authVerifyKey,
		VerifierKeys:           updateVerifierKeys,
		PreparedSnarkVerifiers: make(map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier),
		DB:                     db,
	}

	return &g, nil
}
