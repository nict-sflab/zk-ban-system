package debug

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/akakou/zk-ban-system/core/gm/ent"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban/primitives"
)

func RevokeFromCSV[T any](gmServ *serv.GMServer[T], input io.Reader, period int64) error {
	records, err := csv.NewReader(input).ReadAll()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("empty revocation CSV")
	}
	kColumn := slices.Index(records[0], "k")
	countColumn := slices.Index(records[0], "count")
	if kColumn < 0 || countColumn < 0 {
		return fmt.Errorf("revocation CSV requires k and count columns")
	}
	counts := make(map[int]int)
	for i, record := range records[1:] {
		k, err := strconv.Atoi(record[kColumn])
		if err != nil || k < 1 || int64(k) > period {
			return fmt.Errorf("invalid k in revocation CSV row %d", i+2)
		}
		count, err := strconv.Atoi(record[countColumn])
		if err != nil || count < 0 {
			return fmt.Errorf("invalid count in revocation CSV row %d", i+2)
		}
		counts[k] += count
	}

	ctx := *gmServ.GM.DB.Ctx
	tx, err := gmServ.GM.DB.Client.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, count := range counts {
		for count > 0 {
			batch := make([]*ent.RevocationCreate, min(count, 500))
			for i := range batch {
				batch[i] = tx.Revocation.Create().
					SetNym(primitives.RandBigInt().Bytes()).
					SetRevokedPeriod(int(period)).
					SetSignedPeriod(int(period) - k)
			}
			if err := tx.Revocation.CreateBulk(batch...).Exec(ctx); err != nil {
				return err
			}
			count -= len(batch)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if now := utils.Period(); period <= now {
		_, err = gmServ.GM.PrecomputesForToday(now, true)
	}
	return err
}

func RunRevocationDaemon[T any](ctx context.Context, gmServ *serv.GMServer[T], path string) error {
	lead := min(time.Second, utils.PeriodUnit/10)
	for period := utils.Period() + 1; ; period++ {
		start := time.Unix(0, period*int64(utils.PeriodUnit))
		timer := time.NewTimer(time.Until(start.Add(-lead)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		err = RevokeFromCSV(gmServ, file, period)
		file.Close()
		if err != nil {
			return fmt.Errorf("revoke for period %d: %w", period, err)
		}
		log.Printf("CSV revocations ready for period %d", period)
	}
}
