package gm

import (
	"sync"

	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
	zkbanw "github.com/akakou/zk-ban/witness"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type GroupManager[T any] struct {
	GroupSecretKey         zkbanw.GroupSecretKey
	GroupPublicKey         zkbanw.GroupPublicKey
	JoinVerifyKey          *groth16.VerifyingKey
	AuthVerifyKey          *groth16.VerifyingKey
	VerifierKeys           corecore.SizedVerifyingKeys
	PreparedSnarkVerifiers map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier
	DB                     *DB
	authMu                 sync.Mutex
	authPrecomputes        *coreverifier.PreparedAuthSnarkVerifier
	authVerifier           *precomputes.PreparedAuthVerifyingKey[fr.Vector, *curve.G1Jac, *bls.Proof]
	authKeyName            string
}

func Default[T any](gsk []byte, dbConfig *DBConfig) (*GroupManager[T], error) {
	db, err := NewDB(dbConfig)
	if err != nil {
		return nil, err
	}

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

	g := GroupManager[T]{
		GroupSecretKey:         zkbanw.GroupSecretKey{gskw},
		GroupPublicKey:         zkbanw.GroupPublicKey{gpk},
		JoinVerifyKey:          joinVerifierKey,
		AuthVerifyKey:          authVerifyKey,
		VerifierKeys:           updateVerifierKeys,
		PreparedSnarkVerifiers: make(map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier),
		DB:                     db,
	}

	return &g, nil
}
