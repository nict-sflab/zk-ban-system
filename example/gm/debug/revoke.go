package debug

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/akakou/zk-ban-system/core/gm/ent"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban/bench"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
	"github.com/labstack/echo/v4"
)

const OfflinePeriods int64 = 90

func RevokeFromCSV[T any](gmServ *serv.GMServer[T], input io.Reader, period int64) error {
	if period < 0 {
		return fmt.Errorf("invalid revocation period: %d", period)
	}
	records, err := csv.NewReader(input).ReadAll()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("empty revocation CSV")
	}
	kColumn, countColumn := slices.Index(records[0], "k"), slices.Index(records[0], "count")
	if kColumn < 0 || countColumn < 0 {
		return fmt.Errorf("revocation CSV requires k and count columns")
	}
	var rows []RevocationCount
	for i, record := range records[1:] {
		k, err := strconv.ParseInt(record[kColumn], 10, 64)
		if err != nil || k < 0 || k > period+1 {
			return fmt.Errorf("invalid k in revocation CSV row %d", i+2)
		}
		count, err := strconv.Atoi(record[countColumn])
		if err != nil || count < 0 {
			return fmt.Errorf("invalid count in revocation CSV row %d", i+2)
		}
		// The source CSV measures k from the update period, one after revocation.
		rows = append(rows, RevocationCount{Revoked: period, Signed: period + 1 - k, Count: count})
	}
	return revokeRows(gmServ, rows, false)
}

func revokeRows[T any](gmServ *serv.GMServer[T], rows []RevocationCount, replace bool) error {
	ctx := *gmServ.GM.DB.Ctx
	tx, err := gmServ.GM.DB.Client.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if replace {
		if _, err := tx.Revocation.Delete().Exec(ctx); err != nil {
			return err
		}
	}
	for _, row := range rows {
		for count := row.Count; count > 0; {
			batch := make([]*ent.RevocationCreate, min(count, 500))
			for i := range batch {
				batch[i] = tx.Revocation.Create().SetNym(primitives.RandBigInt().Bytes()).
					SetRevokedPeriod(int(row.Revoked)).SetSignedPeriod(int(row.Signed))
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
	_, err = gmServ.GM.PrecomputesForToday(utils.Period(), true)
	return err
}

type UpdateMetrics struct {
	D            int64 `json:"D"`
	T            int   `json:"T"`
	DeltaL       int   `json:"deltaL"`
	ProofPeriods int   `json:"proof_periods"`
}

func CheckBenchmarkList[T any](gmServ *serv.GMServer[T], setting bench.Setting, period int64) (*UpdateMetrics, error) {
	rl, err := gmServ.GM.QueryUpdateRL(period-int64(setting.D), period)
	if err != nil {
		return nil, err
	}
	return checkRevocationList(rl, setting)
}

func checkRevocationList(rl *witness.RevocationList, setting bench.Setting) (*UpdateMetrics, error) {
	metrics := &UpdateMetrics{D: int64(setting.D), T: len(rl.Entries), ProofPeriods: len(rl.Entries)}
	for _, entry := range rl.Entries {
		seen := make(map[string]struct{})
		for _, accumulator := range entry.Accumulators {
			for _, nym := range accumulator.Nyms {
				seen[nym.String()] = struct{}{}
			}
		}
		// Chunks share endpoints; the two outer bounds are not revocations.
		metrics.DeltaL += len(seen) - 2
	}
	if metrics.T != setting.T || metrics.DeltaL != setting.NymCount {
		return nil, fmt.Errorf("D=%d: actual T=%d ΔL=%d; want T=%d ΔL=%d", setting.D, metrics.T, metrics.DeltaL, setting.T, setting.NymCount)
	}
	return metrics, nil
}

type RevocationCount struct {
	Revoked, Signed int64
	Count           int
}

// Signed periods predate the oldest credential, so each setting adds only its delta.
func BenchmarkHistory(service string, expansion float64, period int64) ([]RevocationCount, []bench.Setting, error) {
	all, err := bench.Settings()
	if err != nil {
		return nil, nil, err
	}
	var settings []bench.Setting
	for _, s := range all {
		if s.Service == service && s.E == expansion && s.K == bench.KList[0] {
			settings = append(settings, s)
		}
	}
	slices.SortFunc(settings, func(a, b bench.Setting) int { return a.D - b.D })
	if len(settings) == 0 || settings[0].D != 1 {
		return nil, nil, fmt.Errorf("no settings for service=%s E=%g", service, expansion)
	}
	var rows []RevocationCount
	signed := period - int64(settings[len(settings)-1].D) - 1
	totalT, totalCount := 0, 0
	for _, s := range settings {
		revoked := period - int64(s.D) - 1
		periods, remaining := s.T-totalT, s.NymCount-totalCount
		if periods < 0 || remaining < periods || signed < int64(periods) {
			return nil, nil, fmt.Errorf("incompatible settings at D=%d", s.D)
		}
		if periods == 0 && remaining > 0 {
			rows = append(rows, RevocationCount{revoked, rows[0].Signed, remaining})
		}
		for i := 0; i < periods; i++ {
			n := remaining / periods
			if i < remaining%periods {
				n++
			}
			rows = append(rows, RevocationCount{revoked, signed, n})
			signed--
		}
		totalT, totalCount = s.T, s.NymCount
	}
	// Switch and Auth read the previous and current periods. Update excludes both.
	daily := settings[0]
	for _, revoked := range []int64{period - 1, period} {
		for i := 0; i < daily.T; i++ {
			count := daily.NymCount / daily.T
			if i < daily.NymCount%daily.T {
				count++
			}
			rows = append(rows, RevocationCount{revoked, revoked - int64(i), count})
		}
	}
	return rows, settings, nil
}

type Benchmark struct {
	mu        sync.RWMutex
	GM        *serv.GMServer[string]
	Service   string
	Expansion float64
	period    int64
	settings  []bench.Setting
	metrics   []*UpdateMetrics
	switchRL  *UpdateMetrics
	authRL    *UpdateMetrics
	refreshMS int64
	err       error
}

func (b *Benchmark) Refresh(period int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.period == period && len(b.metrics) > 0 && b.err == nil {
		return nil
	}
	start := time.Now()
	rows, settings, err := BenchmarkHistory(b.Service, b.Expansion, period)
	if err == nil {
		err = revokeRows(b.GM, rows, true)
	}
	var metrics []*UpdateMetrics
	if err == nil {
		for _, s := range settings {
			m, checkErr := CheckBenchmarkList(b.GM, s, period)
			if checkErr != nil {
				err = checkErr
				break
			}
			if m.T != s.T || m.ProofPeriods != s.T || m.DeltaL != s.NymCount {
				err = fmt.Errorf("GM benchmark mismatch D=%d: T=%d ΔL=%d, want T=%d ΔL=%d", s.D, m.T, m.DeltaL, s.T, s.NymCount)
				break
			}
			metrics = append(metrics, m)
		}
	}
	var current []*UpdateMetrics
	if err == nil {
		for _, revoked := range []int64{period - 1, period} {
			var rl *witness.RevocationList
			rl, err = b.GM.GM.QueryRL(revoked, revoked+1, period)
			if err != nil {
				break
			}
			var m *UpdateMetrics
			m, err = checkRevocationList(rl, settings[0])
			if err != nil {
				break
			}
			current = append(current, m)
		}
	}
	b.err = err
	if err != nil {
		return err
	}
	b.period, b.settings, b.metrics = period, settings, metrics
	b.switchRL, b.authRL = current[0], current[1]
	b.refreshMS = time.Since(start).Milliseconds()
	for _, m := range metrics {
		log.Printf("fixed benchmark ready: service=%s E=%g period=%d D=%d T=%d ΔL=%d refresh_ms=%d", b.Service, b.Expansion, period, m.D, m.T, m.DeltaL, b.refreshMS)
	}
	log.Printf("fixed benchmark ready: period=%d Switch T=%d ΔL=%d Auth T=%d ΔL=%d", period, b.switchRL.T, b.switchRL.DeltaL, b.authRL.T, b.authRL.DeltaL)
	return nil
}

func (b *Benchmark) Middleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Path() == serv.PROVING_KEYS_PATH || c.Path() == serv.GROUP_PUBLIC_KEY_PATH {
			return next(c)
		}
		for {
			b.mu.RLock()
			now := utils.Period()
			if b.period == now && b.err == nil && len(b.metrics) > 0 {
				break
			}
			b.mu.RUnlock()
			if err := b.Refresh(now); err != nil {
				return echo.NewHTTPError(http.StatusServiceUnavailable, err.Error())
			}
		}
		defer b.mu.RUnlock()
		if c.Path() == "/revoke" {
			return echo.NewHTTPError(http.StatusConflict, "manual revocation would change fixed benchmark conditions")
		}
		if c.Path() == serv.REVOCATION_LIST_PATH && c.QueryParam("mode") == "update" {
			before, err := strconv.ParseInt(c.QueryParam("before"), 10, 64)
			index := slices.IndexFunc(b.settings, func(s bench.Setting) bool { return b.period-before == int64(s.D) })
			if err != nil || index < 0 {
				return echo.NewHTTPError(http.StatusBadRequest, "update D is not in the benchmark settings")
			}
			c.Response().Header().Set("X-Debug-T", strconv.Itoa(b.settings[index].T))
			c.Response().Header().Set("X-Debug-Delta-L", strconv.Itoa(b.settings[index].NymCount))
		}
		if c.Path() == serv.REVOCATION_LIST_PATH {
			var m *UpdateMetrics
			switch c.QueryParam("mode") {
			case "switch":
				m = b.switchRL
			case "auth":
				m = b.authRL
			}
			if m != nil {
				c.Response().Header().Set("X-Debug-T", strconv.Itoa(m.T))
				c.Response().Header().Set("X-Debug-Delta-L", strconv.Itoa(m.DeltaL))
			}
		}
		c.Response().Header().Set("X-Debug-Mode", "fixed-benchmark")
		c.Response().Header().Set("X-Debug-E", strconv.FormatFloat(b.Expansion, 'g', -1, 64))
		c.Response().Header().Set("X-Debug-Benchmark-Period", strconv.FormatInt(b.period, 10))
		return next(c)
	}
}

// These handlers run under Middleware's read lock, so a period refresh cannot
// replace revocations halfway through a request.
func (b *Benchmark) Snapshot(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]any{"mode": "fixed-benchmark", "synthetic": true, "service": b.Service,
		"E": b.Expansion, "period": b.period, "updates": b.metrics, "refresh_ms": b.refreshMS,
		"switch": b.switchRL, "auth": b.authRL,
		"daily_T": b.settings[0].T, "daily_deltaL": b.settings[0].NymCount})
}

func (b *Benchmark) Issue(c echo.Context) error {
	d := int64(90)
	if value := c.QueryParam("D"); value != "" {
		var err error
		d, err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid D")
		}
	}
	for _, setting := range b.settings {
		if int64(setting.D) == d {
			return IssueOfflineCredential(b.GM, c, setting, b.period)
		}
	}
	return echo.NewHTTPError(http.StatusBadRequest, "D is not in the benchmark settings")
}

func (b *Benchmark) Run(ctx context.Context) error {
	for {
		next := utils.Period() + 1
		timer := time.NewTimer(time.Until(time.Unix(0, next*int64(utils.PeriodUnit))))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if err := b.Refresh(utils.Period()); err != nil {
			return err
		}
	}
}
