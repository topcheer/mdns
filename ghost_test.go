package mdns

import (
	"net"
	"os"
	"testing"
	"time"
)

// Tests for stale-record handling:
//
//   - a responder must not relay records it has merely cached (RFC 6762 §6),
//     or the records of a host that departed without a goodbye packet are
//     re-issued with their original TTL and never expire on the network;
//   - a browser must stop reporting an instance once the records backing it
//     have expired (RFC 6762 §10.1), and must refresh them before that.
//
// The socket tests use private multicast ports so instances listening on the
// default port (or on the ports used by the other integration tests) cannot
// interfere.

const (
	ghostAnswerPort  = 53871 // TestResponderDoesNotAnswerFromCache
	ghostExpirePort  = 53872 // TestBrowserForgetInstanceWhoseRecordsExpired
	ghostPartialPort = 53873 // TestBrowserCompletesPartialInstance
	ghostRefreshPort = 53874 // TestBrowserRefreshesEveryRecordOfInstance
)

// startGhostServer starts a real server on the given multicast port.
func startGhostServer(t *testing.T, port int, host string) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Port = port
	cfg.HostName = host
	if os.Getenv("MDNS_GHOST_TEST_LOG") != "" {
		// Set to see the servers' own log lines when a socket test fails.
		cfg.LogFunc = func(format string, args ...any) { t.Logf(format, args...) }
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// waitHostProbed waits until the server's own A/AAAA records have been
// probed, which is the state in which it answers queries.
func waitHostProbed(t *testing.T, srv *Server) {
	t.Helper()
	if !waitUntil(8*time.Second, srv.hostProbed.Load) {
		t.Fatal("host records were not probed in time")
	}
	// Probing ends with the records being announced. RFC 6762 §6 rate limiting
	// (at most one multicast per record per second) would otherwise drop the
	// very answer the test is waiting for.
	time.Sleep(1200 * time.Millisecond)
}

// multicastFrom puts a message on the wire from srv's socket. Every server
// on the same port receives it, including srv itself (multicast loopback).
func multicastFrom(t *testing.T, srv *Server, msg *Message) {
	t.Helper()
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if err := srv.conn.WriteMulticast(data); err != nil {
		t.Fatalf("WriteMulticast: %v", err)
	}
}

// startSniffer listens on the same group and port and sees every packet.
func startSniffer(t *testing.T, port int) *MulticastConn {
	t.Helper()
	conn, err := NewMulticastConn(port, false, nil)
	if err != nil {
		t.Fatalf("NewMulticastConn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// waitForPacket reads packets until one satisfies match, or the timeout
// elapses (returns nil).
func waitForPacket(t *testing.T, conn *MulticastConn, timeout time.Duration, match func(*Message) bool) *Message {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case pkt := <-conn.Packets():
			msg, err := UnpackMessage(pkt.Data)
			if err != nil {
				continue
			}
			if match(msg) {
				return msg
			}
		case <-deadline:
			return nil
		}
	}
}

// collectQueries returns every query seen on the wire for the given duration.
func collectQueries(t *testing.T, conn *MulticastConn, d time.Duration) []*Message {
	t.Helper()
	var msgs []*Message
	deadline := time.After(d)
	for {
		select {
		case pkt := <-conn.Packets():
			if msg, err := UnpackMessage(pkt.Data); err == nil && msg.IsQuery() {
				msgs = append(msgs, msg)
			}
		case <-deadline:
			return msgs
		}
	}
}

func hasQuestion(msg *Message, name string, rrType uint16) bool {
	key := rrKey(name, rrType)
	for _, q := range msg.Questions {
		if rrKey(q.Name, q.Type) == key {
			return true
		}
	}
	return false
}

func findInstance(b *Browser, name string) *ServiceInstanceInfo {
	for _, info := range b.Instances() {
		if info.Name == name {
			return info
		}
	}
	return nil
}

// cacheWithExpiry stores a record with a chosen expiry so a test can present
// a record as "about to expire" without waiting for a real TTL to elapse.
func cacheWithExpiry(c *Cache, rr *ResourceRecord, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := rrKey(rr.Name, rr.Type)
	c.records[key] = append(c.records[key], &cachedRecord{rr: rr, expires: expires, received: time.Now()})
}

func waitUntil(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestResponderDoesNotAnswerFromCache verifies that a server answers
// questions only with records it is authoritative for (RFC 6762 §6: "Multicast
// DNS responders MUST answer queries using authoritative records").
//
// Records learned from other hosts may describe a host that has since
// departed. Relaying them makes every listener re-learn the record with its
// original TTL, so it never expires: this is how a crashed instance stayed
// visible to the whole network.
func TestResponderDoesNotAnswerFromCache(t *testing.T) {
	bystander := startGhostServer(t, ghostAnswerPort, "ghost-bystander")
	waitHostProbed(t, bystander)

	// Records of a departed peer that the bystander has in its cache.
	departed := []*ResourceRecord{
		{Name: "Departed._ghost._tcp.local.", Type: TypeSRV, Class: ClassIN, TTL: 120, CacheFlush: true, Port: 8080, Target: "departed-host.local."},
		{Name: "Departed._ghost._tcp.local.", Type: TypeTXT, Class: ClassIN, TTL: 75, CacheFlush: true, Text: []string{"id=departed"}},
		{Name: "departed-host.local.", Type: TypeA, Class: ClassIN, TTL: 120, CacheFlush: true, IP: net.IPv4(10, 99, 99, 99)},
	}
	for _, rr := range departed {
		bystander.Cache().Upsert(rr, net.IPv4(10, 99, 99, 1))
	}

	querier := startGhostServer(t, ghostAnswerPort, "ghost-querier")
	ownHost := normalizeName(bystander.Config().HostName)

	multicastFrom(t, querier, &Message{
		Header: Header{QDCount: 4},
		Questions: []*Question{
			{Name: "Departed._ghost._tcp.local.", Type: TypeSRV, Class: ClassIN},
			{Name: "Departed._ghost._tcp.local.", Type: TypeTXT, Class: ClassIN},
			{Name: "departed-host.local.", Type: TypeA, Class: ClassIN},
			// Control: a record the bystander IS authoritative for.
			{Name: ownHost, Type: TypeA, Class: ClassIN},
		},
	})

	// The control proves the bystander received the query and answered.
	if !waitUntil(4*time.Second, func() bool {
		return querier.Cache().HasValidRecord(rrKey(ownHost, TypeA))
	}) {
		t.Fatal("bystander never answered for its own host record; the test setup is broken")
	}

	for _, rr := range departed {
		if querier.Cache().HasValidRecord(rrKey(rr.Name, rr.Type)) {
			t.Errorf("bystander answered with %s type %d, a record it merely cached from a departed peer",
				rr.Name, rr.Type)
		}
	}
}

// TestBrowserForgetInstanceWhoseRecordsExpired verifies that an instance whose
// records have all expired leaves the browser. A host that crashes sends no
// goodbye packet, so no removal notification ever arrives; without this, the
// browser reports the instance for the life of the process.
func TestBrowserForgetInstanceWhoseRecordsExpired(t *testing.T) {
	looker := startGhostServer(t, ghostExpirePort, "ghost-looker")
	browser, err := looker.Browse("_ghost-expire._tcp")
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	events, err := browser.Start()
	if err != nil {
		t.Fatalf("Browser.Start: %v", err)
	}
	defer browser.Stop()

	const instance = "Departed._ghost-expire._tcp.local."
	// An announcement with a 1 second TTL; the sender then goes silent.
	multicastFrom(t, looker, &Message{
		Header: Header{Flags: flagResponse | flagAuthoritative, ANCount: 4},
		Answers: []*ResourceRecord{
			{Name: "_ghost-expire._tcp.local.", Type: TypePTR, Class: ClassIN, TTL: 1, Target: instance},
			{Name: instance, Type: TypeSRV, Class: ClassIN, TTL: 1, CacheFlush: true, Port: 8080, Target: "departed-host.local."},
			{Name: instance, Type: TypeTXT, Class: ClassIN, TTL: 1, CacheFlush: true, Text: []string{"id=departed"}},
			{Name: "departed-host.local.", Type: TypeA, Class: ClassIN, TTL: 1, IP: net.IPv4(10, 99, 99, 99)},
		},
	})

	if !waitUntil(3*time.Second, func() bool { return findInstance(browser, "Departed") != nil }) {
		t.Fatal("browser never reported the announced instance")
	}
	if !waitUntil(3*time.Second, func() bool {
		return !looker.Cache().HasValidRecord(rrKey(instance, TypeSRV)) &&
			!looker.Cache().HasValidRecord(rrKey("_ghost-expire._tcp.local.", TypePTR))
	}) {
		t.Fatal("announced records did not expire")
	}

	// The browser notices on its next maintenance pass.
	if !waitUntil(12*time.Second, func() bool { return findInstance(browser, "Departed") == nil }) {
		t.Fatal("browser still reports the instance although every record backing it has expired")
	}

	deadline := time.After(12 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Action == EventRemove && ev.Instance != nil && ev.Instance.Name == "Departed" {
				return
			}
		case <-deadline:
			t.Fatal("no EventRemove was delivered for the expired instance")
		}
	}
}

// TestBrowserCompletesPartialInstance verifies that a browser which received
// only the PTR record of an instance asks for the remaining SRV/TXT records
// (RFC 6763 §4.1: on receiving a PTR record, the client SHOULD issue queries
// for the SRV and TXT records). Relying on the announcement to carry them in
// the additional section leaves the instance without port, addresses and text
// whenever that section is missing or lost.
func TestBrowserCompletesPartialInstance(t *testing.T) {
	looker := startGhostServer(t, ghostPartialPort, "ghost-partial-looker")
	sniffer := startSniffer(t, ghostPartialPort)
	browser, err := looker.Browse("_ghost-partial._tcp")
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	if _, err := browser.Start(); err != nil {
		t.Fatalf("Browser.Start: %v", err)
	}
	defer browser.Stop()

	const instance = "Partial._ghost-partial._tcp.local."
	// A responder that puts nothing but the PTR record on the wire.
	multicastFrom(t, looker, &Message{
		Header:  Header{Flags: flagResponse | flagAuthoritative, ANCount: 1},
		Answers: []*ResourceRecord{{Name: "_ghost-partial._tcp.local.", Type: TypePTR, Class: ClassIN, TTL: 4500, Target: instance}},
	})

	if !waitUntil(3*time.Second, func() bool { return findInstance(browser, "Partial") != nil }) {
		t.Fatal("browser never reported the instance announced by PTR")
	}

	asked := waitForPacket(t, sniffer, 3*time.Second, func(m *Message) bool {
		return m.IsQuery() && hasQuestion(m, instance, TypeSRV) && hasQuestion(m, instance, TypeTXT)
	})
	if asked == nil {
		t.Fatal("browser never asked for the SRV/TXT records of the incomplete instance")
	}

	// The owner answers; the instance must become complete.
	multicastFrom(t, looker, &Message{
		Header: Header{Flags: flagResponse | flagAuthoritative, ANCount: 3},
		Answers: []*ResourceRecord{
			{Name: instance, Type: TypeSRV, Class: ClassIN, TTL: 4500, CacheFlush: true, Port: 8080, Target: "partial-host.local."},
			{Name: instance, Type: TypeTXT, Class: ClassIN, TTL: 4500, CacheFlush: true, Text: []string{"id=partial"}},
			{Name: "partial-host.local.", Type: TypeA, Class: ClassIN, TTL: 4500, IP: net.IPv4(10, 99, 99, 98)},
		},
	})

	if !waitUntil(3*time.Second, func() bool {
		info := findInstance(browser, "Partial")
		return info != nil && info.Port == 8080 && len(info.IPs) == 1 && len(info.Text) == 1
	}) {
		info := findInstance(browser, "Partial")
		t.Fatalf("instance was not completed from the owner's answer: %+v", info)
	}
}

// TestBrowserRefreshesEveryRecordOfInstance verifies that the maintenance
// query sent while an instance approaches expiry covers all of its records
// (RFC 6762 §5.2). Refreshing only the SRV record lets the TXT record expire
// after 75 seconds and the address records after 120 seconds, so the instance
// is later resolved without its text or addresses.
func TestBrowserRefreshesEveryRecordOfInstance(t *testing.T) {
	looker := startGhostServer(t, ghostRefreshPort, "ghost-refresh-looker")
	sniffer := startSniffer(t, ghostRefreshPort)
	browser, err := looker.Browse("_ghost-refresh._tcp")
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	defer browser.Stop()

	const (
		due   = "Due._ghost-refresh._tcp.local."
		fresh = "Fresh._ghost-refresh._tcp.local."
	)
	cacheWithExpiry(looker.cache, &ResourceRecord{Name: due, Type: TypeSRV, Class: ClassIN, TTL: 120, Port: 8080, Target: "due-host.local."}, time.Now().Add(8*time.Second))
	cacheWithExpiry(looker.cache, &ResourceRecord{Name: due, Type: TypeTXT, Class: ClassIN, TTL: 75, Text: []string{"id=due"}}, time.Now().Add(6*time.Second))
	cacheWithExpiry(looker.cache, &ResourceRecord{Name: "due-host.local.", Type: TypeA, Class: ClassIN, TTL: 120, IP: net.IPv4(10, 99, 99, 97)}, time.Now().Add(8*time.Second))
	looker.cache.Upsert(&ResourceRecord{Name: fresh, Type: TypeSRV, Class: ClassIN, TTL: 120, Port: 8081, Target: "fresh-host.local."}, nil)
	looker.cache.Upsert(&ResourceRecord{Name: fresh, Type: TypeTXT, Class: ClassIN, TTL: 75, Text: []string{"id=fresh"}}, nil)

	browser.mu.Lock()
	browser.instances[lowerName(due)] = &ServiceInstanceInfo{
		Name: "Due", Type: browser.serviceType, Domain: browser.domain,
		Host: "due-host.local.", Port: 8080,
	}
	browser.instances[lowerName(fresh)] = &ServiceInstanceInfo{
		Name: "Fresh", Type: browser.serviceType, Domain: browser.domain,
		Host: "fresh-host.local.", Port: 8081,
	}
	browser.mu.Unlock()

	// Let the browser's own start-up query go by before the pass under test.
	time.Sleep(300 * time.Millisecond)
	browser.refreshExpiringRecords()

	queries := collectQueries(t, sniffer, 500*time.Millisecond)
	for _, want := range []struct {
		name   string
		rrType uint16
	}{
		{due, TypeSRV},
		{due, TypeTXT},
		{"due-host.local.", TypeA},
		{"due-host.local.", TypeAAAA},
	} {
		found := false
		for _, msg := range queries {
			if hasQuestion(msg, want.name, want.rrType) {
				found = true
			}
		}
		if !found {
			t.Errorf("no refresh query for %s type %d", want.name, want.rrType)
		}
	}
	for _, msg := range queries {
		for _, q := range msg.Questions {
			if rrKey(q.Name, q.Type) == rrKey(fresh, TypeSRV) || rrKey(q.Name, q.Type) == rrKey(fresh, TypeTXT) {
				t.Errorf("instance with fresh records was queried unnecessarily")
			}
		}
	}
}

// TestPassiveObservationShortensRemainingTTL verifies that passive observation
// of failures (RFC 6762 §10.5) actually shortens the lifetime of a cached
// record. Queries for a name that keep going unanswered mean the owner may be
// gone; the record is cut to 10 seconds so it expires promptly instead of
// being kept for a record that was never received again.
func TestPassiveObservationShortensRemainingTTL(t *testing.T) {
	srv := newTestServerWithCtx()
	rr := &ResourceRecord{Name: "departed.local.", Type: TypeA, Class: ClassIN, TTL: 120, CacheFlush: true, IP: net.IPv4(10, 99, 99, 99)}
	// A shared record: unanswered queries for it are normal, because a
	// responder stays silent while the querier lists it as a known answer.
	ptr := &ResourceRecord{Name: "_ghost-passive._tcp.local.", Type: TypePTR, Class: ClassIN, TTL: 4500, Target: "Live._ghost-passive._tcp.local."}
	srv.cache.Upsert(rr, nil)
	srv.cache.Upsert(ptr, nil)

	// Several queries for both names from other devices, and no answer seen.
	for i := 0; i < 3; i++ {
		srv.trackPassiveQuery("Departed.local.")
		srv.trackPassiveQuery(ptr.Name)
	}
	srv.handlePassiveObservation()

	if got := srv.cache.RecordRemainingTTL(rrKey(rr.Name, TypeA)); got > 10 {
		t.Fatalf("remaining TTL of the unique record was not shortened: got %ds, want <= 10s", got)
	}
	if got := srv.cache.RecordRemainingTTL(rrKey(ptr.Name, TypePTR)); got <= 10 {
		t.Fatalf("remaining TTL of the shared record was shortened: got %ds, want > 10s", got)
	}
}
