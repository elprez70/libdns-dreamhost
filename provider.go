package dreamhost

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with Dreamhost.
type Provider struct {
	APIKey string `json:"api_key,omitempty"`
	Logger *zap.Logger

	// no lock across calls, since certmagic cleans up one challenge while
	// presenting another, and each call can take minutes
	loggerOnce sync.Once
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {

	apiRecords, err := p.listRecords(ctx, zone, "", "")
	if err != nil {
		return nil, err
	}

	// a record libdns can't parse is given back as it came, so one oddly
	// shaped record doesn't hide the rest of the zone from the caller
	var records []libdns.Record
	for _, rec := range apiRecords {
		rr := libdns.RR{Name: rec.Name, Type: rec.Type, Data: rec.Value}
		r, err := rr.Parse()
		if err != nil {
			p.getLogger().Warn("[dreamhost] returning a record unparsed",
				zap.String("zone", zone),
				zap.String("name", rec.Name),
				zap.String("type", rec.Type),
				zap.Error(err))
			r = rr
		}
		records = append(records, r)
	}
	return records, nil
}

func (p *Provider) addDNSRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var createdRecords []libdns.Record
	p.getLogger().Info("[dreamhost] Creating DNS records", zap.String("zone", zone), zap.Any("records", records))
	for _, record := range records {
		if err := p.createRecord(ctx, zone, record.RR()); err != nil {
			return createdRecords, err
		}
		createdRecords = append(createdRecords, record)
	}

	return createdRecords, nil
}

func (p *Provider) removeDNSRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var deletedRecords []libdns.Record

	for _, record := range records {
		if err := p.deleteRecord(ctx, zone, record.RR()); err != nil {
			return deletedRecords, err
		}
		deletedRecords = append(deletedRecords, record)
	}

	return deletedRecords, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {

	created, err := p.addDNSRecords(ctx, zone, records)
	if err != nil {
		return nil, err
	}

	// DreamHost's nameservers take minutes to agree on a new TXT record, and
	// an ACME CA may query any of them, so wait for ALL of them
	nameservers, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return nil, err
	}
	for _, record := range created {
		rr := record.RR()
		if rr.Type == "TXT" {
			fqdn := rr.Name + "." + zone
			err := p.waitForPropagation(ctx, nameservers, fqdn, rr.Data)
			if err != nil {
				return nil, err
			}
		}
	}
	return created, nil
}

// SetRecords makes the given records the only ones in the zone for each
// name and type among them, as libdns defines it: a record already there is
// left alone, one no longer wanted is replaced in place by one that's
// missing, and what's left over is deleted or created. It returns the
// records it was given.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	type nameType struct{ name, typ string }
	groups := make(map[nameType][]libdns.Record)
	var order []nameType
	for _, record := range records {
		rr := record.RR()
		key := nameType{rr.Name, rr.Type}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], record)
	}

	var set []libdns.Record
	for _, key := range order {
		if err := p.setGroup(ctx, zone, key.name, key.typ, groups[key]); err != nil {
			return set, err
		}
		set = append(set, groups[key]...)
	}
	return set, nil
}

// setGroup makes records, all of one name and type, the only records of
// that name and type in zone.
func (p *Provider) setGroup(ctx context.Context, zone, name, typ string, records []libdns.Record) error {
	field, ok := fieldNames[typ]
	if !ok {
		return fmt.Errorf("dreamhost: record type %s isn't supported", typ)
	}
	existing, err := p.listRecords(ctx, zone, name, typ)
	if err != nil {
		return err
	}

	kept := make([]bool, len(existing))
	var missing []libdns.RR
	for _, record := range records {
		rr := record.RR()
		found := false
		for i, rec := range existing {
			if !kept[i] && rec.field(field) == rr.Data {
				kept[i], found = true, true
				break
			}
		}
		if !found {
			missing = append(missing, rr)
		}
	}
	var unwanted []apiRecord
	for i, rec := range existing {
		if kept[i] {
			continue
		}
		if rec.IsProtected {
			return fmt.Errorf("dreamhost: %s record %s=%q is managed by DreamHost and can't be replaced",
				rec.Type, rec.Name, rec.Value)
		}
		unwanted = append(unwanted, rec)
	}

	for len(unwanted) > 0 && len(missing) > 0 {
		if err := p.updateRecord(ctx, zone, unwanted[0], missing[0]); err != nil {
			return err
		}
		unwanted, missing = unwanted[1:], missing[1:]
	}
	for _, rec := range unwanted {
		if err := p.deleteAPIRecord(ctx, zone, rec); err != nil {
			return err
		}
	}
	for _, rr := range missing {
		if err := p.createRecord(ctx, zone, rr); err != nil {
			return err
		}
	}
	return nil
}

// DeleteRecords deletes the records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {

	return p.removeDNSRecords(ctx, zone, records)
}

// waitForPropagation polls each of nameservers directly until every one of
// them serves expectedValue at fqdn, or ctx is done.
func (p *Provider) waitForPropagation(ctx context.Context, nameservers []*net.NS, fqdn string, expectedValue string) error {
	logger := p.getLogger().With(zap.String("fqdn", fqdn))
	logger.Info("[dreamhost] waiting for TXT record to propagate")
	pending := nameservers
	for {
		var stillPending []*net.NS
		for _, ns := range pending {
			if !hasTXT(ctx, ns.Host, fqdn, expectedValue) {
				stillPending = append(stillPending, ns)
			}
		}
		if len(stillPending) == 0 {
			logger.Info("[dreamhost] TXT record visible on all nameservers")
			return nil
		}
		pending = stillPending

		hosts := make([]string, len(pending))
		for i, ns := range pending {
			hosts[i] = ns.Host
		}
		logger.Info("[dreamhost] TXT record not yet visible, retrying in 15s",
			zap.Strings("nameservers", hosts))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Second):
		}
	}
}

// hasTXT reports whether nameserver serves value at fqdn. It queries the
// nameserver directly so no recursive resolver's cache is involved.
func hasTXT(ctx context.Context, nameserver, fqdn, value string) bool {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(nameserver, "53"))
		},
	}
	records, err := r.LookupTXT(ctx, fqdn)
	if err != nil {
		return false
	}
	for _, rec := range records {
		if rec == value {
			return true
		}
	}
	return false
}

func (p *Provider) getLogger() *zap.Logger {
	p.loggerOnce.Do(func() {
		if p.Logger == nil {
			p.Logger = zap.Must(zap.NewProduction())
		}
	})
	return p.Logger
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
