package gm

import (
	"github.com/akakou/zk-ban-system/utils/codec"
)

func (gm *GroupManager[T]) RevocationList(before, now int64) ([]byte, error) {
	rl, err := gm.QueryUpdateRL(before, now)
	if err != nil {
		return nil, err
	}

	res, err := codec.MarshalRevocationList(rl)

	return res, err
}
