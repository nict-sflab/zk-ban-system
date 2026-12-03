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

const OfflinePeriods int64 = 90

func RevokeFromCSV[T any](gmServ *serv.GMServer[T], input io.Reader, period int64) error {
	return revokeFromCSV(gmServ, input, period, period+1)
}

func RevokeHistoryFromCSV[T any](gmServ *serv.GMServer[T], input io.Reader, period int64) error {
	// QueryUpdateRL starts one period before the credential's period.
	return revokeFromCSV(gmServ, input, period-OfflinePeriods-1, period+1)
}

func revokeFromCSV[T any](gmServ *serv.GMServer[T], input io.Reader, before, after int64) error {
	if before < 0 || before >= after {
		return fmt.Errorf("invalid revocation period range: %d to %d", before, after)
	}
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
		if err != nil || k < 1 || int64(k) > before {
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
	for period := before; period < after; period++ {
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
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if now := utils.Period(); before <= now {
		_, err = gmServ.GM.PrecomputesForToday(now, true)
	}
	return err
}

func RunRevocationDaemon[T any](ctx context.Context, gmServ *serv.GMServer[T], path string, period int64) error {
	timer := time.NewTimer(time.Until(time.Unix(0, period*int64(utils.PeriodUnit))))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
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
		period++
		start := time.Unix(0, period*int64(utils.PeriodUnit))
		timer.Reset(time.Until(start))
	}
}
