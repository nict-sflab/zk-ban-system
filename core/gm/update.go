package gm

import (
	"encoding/base64"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm/ent/updateticket"
	"github.com/cockroachdb/errors"
)

var ErrAlreadyIssueCredential = errors.New("already issue credential")
var ErrCredentialNotFound = errors.New("ent: credential not found")
var ErrTicketAlreadyUsed = errors.New("ticket already has benn used")

func (gm *GroupManager[T]) UpdateCredential(req *core.UpdateRequest, now int64) (string, error) {
	if req == nil || req.UpdateRequest == nil || req.UpdateRequest.PublicKey == nil || req.UpdateRequest.PublicKey.Number == nil {
		return "", errors.New("missing update public key")
	}
	if req.Before > now {
		return "", errors.New("credential period is after current period")
	}
	registeredCred, err := gm.queryAlreadyRegisteredCredential(req.UpdateRequest.PublicKey.Number.Bytes())
	if err != nil {
		return "", err
	}

	if registeredCred != "" {
		return registeredCred, nil
	}

	if req.UpdateRequest.Proof == nil || req.UpdateRequest.UpdateTicket == nil || req.UpdateRequest.UpdateTicket.Number == nil {
		return "", errors.New("missing update proof or ticket")
	}

	ticketExist := gm.DB.Client.UpdateTicket.Query().
		Where(updateticket.Ticket(req.UpdateRequest.UpdateTicket.Number.Bytes())).
		ExistX(*gm.DB.Ctx)

	if ticketExist {
		return "", ErrTicketAlreadyUsed
	}

	index := core.KeyIndex{
		First:  now,
		Second: req.Before,
	}

	verifier, err := gm.ReadyUpdateVerifyKey(index)
	if err != nil {
		return "", err
	}

	err = gm.UpdateVerifyKey.VerifyPrepared(verifier.Prepared, req.UpdateRequest)
	if err != nil {
		return "", err
	}

	cred, err := gm.GroupSecretKey.IssueCredential(req.UpdateRequest.PublicKey)
	if err != nil {
		return "", err
	}

	gm.DB.Client.UpdateTicket.Create().
		SetTicket(req.UpdateRequest.UpdateTicket.Number.Bytes()).
		SaveX(*gm.DB.Ctx)

	gm.DB.Client.Credential.Create().
		SetCredential(cred.Signature).
		SetPublicKey(req.UpdateRequest.PublicKey.Number.Bytes()).
		SaveX(*gm.DB.Ctx)

	resp := base64.URLEncoding.EncodeToString(cred.Signature)
	return resp, nil
}
