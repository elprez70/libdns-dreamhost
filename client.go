package dreamhost

import (
	"strings"

	"github.com/adamantal/go-dreamhost/api"
	"github.com/libdns/libdns"
)

func (p *Provider) init() error {
	client, err := api.NewClient(p.APIKey, nil)
	if err != nil {
		return err
	}
	p.client = *client
	return nil
}

func recordFromApiDnsRecord(apiDnsRecord api.DNSRecord) libdns.RR {
	var rec libdns.RR
	rec.Type = string(apiDnsRecord.Type)
	rec.Data = apiDnsRecord.Value
	// We need to get the name minus the zone to match what libdns expects
	rec.Name = libdns.RelativeName(apiDnsRecord.Record, apiDnsRecord.Zone)
	// Dreamhost API does not provide TTL, so we set a default to 0.
	rec.TTL = 0
	return rec
}

func apiDnsRecordInputFromRecord(record libdns.Record, zone string) api.DNSRecordInput {
	rr := record.RR() // Get the RR from the Record interface
	var recordInput api.DNSRecordInput
	recordInput.Type = api.RecordType(rr.Type)
	recordInput.Value = rr.Data
	// Dreamhost expects the record name to be absolute, without a dot at the end
	zone = strings.TrimRight(zone, ".")
	recordInput.Record = libdns.AbsoluteName(rr.Name, zone)
	return recordInput
}
