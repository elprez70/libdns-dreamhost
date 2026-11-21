package dreamhost

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/adamantal/go-dreamhost/api"
	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with Dreamhost.
type Provider struct {
	APIKey string `json:"api_key,omitempty"`
	Logger *zap.Logger
	client api.Client
	once   sync.Once
	mutex  sync.Mutex
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	err := p.init()
	if err != nil {
		return nil, err
	}

	var records []libdns.Record

	apiRecords, err := p.client.ListDNSRecords(ctx)
	if err != nil {
		return nil, err
	}

	// translate each Dreamhost Domain Record to a libdns Record
	for _, rec := range apiRecords {
		if rec.Zone == zone {
			records = append(records, recordFromApiDnsRecord(rec))
		}

	}

	return records, nil
}

func (p *Provider) addDNSRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var createdRecords []libdns.Record
	p.getLogger().Info("[dreamhost] Creating DNS records", zap.String("zone", zone), zap.Any("records", records))
	for _, record := range records {
		apiInputRecord := apiDnsRecordInputFromRecord(record, zone)
		err := p.client.AddDNSRecord(ctx, apiInputRecord)
		// an identical record is what the caller asked for, e.g., an ACME
		// challenge left over from an interrupted attempt
		if err != nil && !strings.Contains(err.Error(), "record_already_exists") {
			return createdRecords, err
		}
		createdRecords = append(createdRecords, record)
	}

	return createdRecords, nil
}

func (p *Provider) removeDNSRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var deletedRecords []libdns.Record

	for _, record := range records {
		apiInputRecord := apiDnsRecordInputFromRecord(record, zone)
		err := p.client.RemoveDNSRecord(ctx, apiInputRecord)
		if err != nil && !strings.Contains(err.Error(), "no_such_record") {
			return deletedRecords, err
		}
		deletedRecords = append(deletedRecords, record)
	}

	return deletedRecords, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	err := p.init()
	if err != nil {
		return nil, err
	}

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

// SetRecords sets the records in the zone, either by updating existing records or creating new ones.
// It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	err := p.init()
	if err != nil {
		return nil, err
	}

	return p.addDNSRecords(ctx, zone, records)
}

// DeleteRecords deletes the records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	err := p.init()
	if err != nil {
		return nil, err
	}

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
	if p.Logger == nil {
		p.Logger = zap.Must(zap.NewProduction())
	}
	return p.Logger
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
